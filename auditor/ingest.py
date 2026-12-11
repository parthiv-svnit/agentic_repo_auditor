"""Safe loading of source code from a local directory, uploads, zips or GitHub.

The auditor reads code it does not trust, so every entry point enforces limits:

* directory scans never follow symlinks out of the root, and a deployment can
  restrict which roots may be scanned at all (``AUDITOR_ALLOWED_ROOTS``);
* archives are read **in memory only** (no extraction, so zip-slip cannot
  write anywhere) with per-file and total size caps against zip bombs;
* GitHub repositories are fetched selectively by :mod:`auditor.github`.
"""

from __future__ import annotations

import io
import os
import posixpath
import re
import zipfile
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from auditor.models import Repository, SourceFile

LANGUAGE_BY_EXTENSION: dict[str, str] = {
    ".py": "python", ".pyw": "python",
    ".js": "javascript", ".jsx": "javascript", ".mjs": "javascript", ".cjs": "javascript",
    ".ts": "typescript", ".tsx": "typescript",
    ".java": "java", ".kt": "kotlin", ".kts": "kotlin", ".scala": "scala",
    ".go": "go", ".rs": "rust", ".c": "c", ".h": "c",
    ".cpp": "cpp", ".cc": "cpp", ".cxx": "cpp", ".hpp": "cpp",
    ".cs": "csharp", ".php": "php", ".rb": "ruby", ".swift": "swift", ".dart": "dart",
    ".vue": "vue", ".svelte": "svelte", ".html": "html", ".htm": "html",
    ".sql": "sql", ".sh": "shell", ".bash": "shell", ".zsh": "shell", ".ps1": "powershell",
    ".yml": "yaml", ".yaml": "yaml", ".json": "json", ".toml": "toml",
    ".ini": "ini", ".cfg": "ini", ".conf": "ini", ".properties": "ini",
    ".tf": "terraform", ".xml": "xml", ".gradle": "gradle", ".md": "markdown",
}
LANGUAGE_BY_FILENAME: dict[str, str] = {
    "dockerfile": "dockerfile",
    "containerfile": "dockerfile",
    "makefile": "makefile",
    "jenkinsfile": "groovy",
    "procfile": "ini",
    ".gitignore": "ignore",
    ".dockerignore": "ignore",
}
CODE_LANGUAGES = frozenset({
    "python", "javascript", "typescript", "java", "kotlin", "scala", "go", "rust",
    "c", "cpp", "csharp", "php", "ruby", "swift", "dart", "vue", "svelte", "sql",
    "shell", "powershell", "groovy",
})

IGNORED_DIRS = frozenset({
    ".git", ".hg", ".svn", "node_modules", "bower_components", "vendor",
    "venv", ".venv", "env", "virtualenv", "site-packages", "__pycache__",
    ".mypy_cache", ".pytest_cache", ".ruff_cache", ".tox", ".nox",
    "dist", "build", "target", "out", ".next", ".nuxt", ".gradle", ".idea",
    ".vscode", "coverage", "htmlcov", ".terraform", ".audit_history",
})
LOCKFILES = frozenset({
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "pipfile.lock",
    "uv.lock", "cargo.lock", "go.sum", "composer.lock", "gemfile.lock",
})


@dataclass(frozen=True)
class IngestLimits:
    max_file_bytes: int = 1_000_000
    max_files: int = 5_000
    max_total_bytes: int = 60_000_000  # uncompressed bytes read in one ingest


class IngestError(ValueError):
    """Raised for input the auditor refuses to read (with a user-facing message)."""


def detect_language(path: str) -> str | None:
    """Return the language for a path, or None if the file is not auditable."""
    name = posixpath.basename(path).lower()
    if name.startswith(".env") or name.endswith(".env"):
        return "dotenv"
    if name in LANGUAGE_BY_FILENAME:
        return LANGUAGE_BY_FILENAME[name]
    if name.startswith("dockerfile."):
        return "dockerfile"
    return LANGUAGE_BY_EXTENSION.get(posixpath.splitext(name)[1])


def is_dotenv(path: str) -> bool:
    """True for real env files; templates such as .env.example are ordinary text."""
    name = posixpath.basename(path).lower()
    if any(name.endswith(s) for s in (".example", ".sample", ".template", ".dist")):
        return False
    return detect_language(path) == "dotenv"


_TEST_PATH = re.compile(
    r"(^|/)(tests?|__tests__|spec|specs|fixtures?|testdata)(/|$)"
    r"|(^|/)(test_[^/]*|[^/]*_test\.\w+|[^/]*\.(test|spec)\.\w+|conftest\.py)$"
)


def is_test_path(path: str) -> bool:
    return bool(_TEST_PATH.search(path.lower()))


def skip_reason(path: str, size: int, limits: IngestLimits) -> str | None:
    name = posixpath.basename(path).lower()
    if name in LOCKFILES:
        return "lockfile"
    if name.endswith((".min.js", ".min.css", ".map")):
        return "minified"
    if detect_language(path) is None:
        return "unsupported_type"
    if size > limits.max_file_bytes:
        return "too_large"
    return None


def _decode(data: bytes) -> str | None:
    """Decode text, treating NUL bytes or invalid UTF-8 as binary."""
    if b"\x00" in data[:8192]:
        return None
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return None


class FileCollector:
    """Accumulates files while applying limits and recording skip reasons."""

    def __init__(self, limits: IngestLimits) -> None:
        self.limits = limits
        self.files: list[SourceFile] = []
        self.skipped: Counter[str] = Counter()
        self.total_bytes = 0

    @property
    def full(self) -> bool:
        return len(self.files) >= self.limits.max_files

    def accept(self, path: str, size: int) -> bool:
        """Decide from metadata alone, before reading or decompressing anything."""
        reason = skip_reason(path, size, self.limits)
        if reason is None and self.full:
            reason = "file_limit"
        if reason is None and self.total_bytes + size > self.limits.max_total_bytes:
            reason = "total_size_limit"
        if reason:
            self.skipped[reason] += 1
            return False
        return True

    def add(self, path: str, data: bytes) -> None:
        if len(data) > self.limits.max_file_bytes:  # declared size lied (zip bombs do)
            self.skipped["too_large"] += 1
            return
        text = _decode(data)
        if text is None:
            self.skipped["binary"] += 1
            return
        self.total_bytes += len(data)
        self.files.append(SourceFile(path=path, language=detect_language(path) or "text",
                                     content=text, size_bytes=len(data)))

    def build(self, name: str, origin: str) -> Repository:
        if not self.files:
            raise IngestError("No auditable source files were found in the selected target.")
        self.files.sort(key=lambda f: f.path)
        return Repository(name=name, origin=origin, files=self.files, skipped=dict(self.skipped))


def _is_ignored_dir(name: str) -> bool:
    return name in IGNORED_DIRS or name.endswith(".egg-info")


def in_ignored_dir(path: str) -> bool:
    return any(_is_ignored_dir(part) for part in path.split("/")[:-1])


# --------------------------------------------------------------------------- local


def allowed_roots_from_env() -> list[Path] | None:
    """Roots a deployment allows scanning. ``None`` means unrestricted (local use)."""
    raw = os.getenv("AUDITOR_ALLOWED_ROOTS", "").strip()
    if not raw:
        return None
    return [Path(p).resolve() for p in raw.split(os.pathsep) if p.strip()]


def check_path_allowed(path: Path, allowed_roots: list[Path] | None) -> Path:
    resolved = path.expanduser().resolve()
    if allowed_roots is not None and not any(
        resolved == root or root in resolved.parents for root in allowed_roots
    ):
        roots = ", ".join(str(r) for r in allowed_roots)
        raise IngestError(f"Scanning is restricted to: {roots}")
    return resolved


def _walk_files(root: Path, skipped: Counter[str]) -> Iterator[tuple[str, Path]]:
    for current, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if not _is_ignored_dir(d))
        for filename in sorted(files):
            full = Path(current, filename)
            if full.is_symlink():  # could point outside the allowed root
                skipped["symlink"] += 1
                continue
            yield full.relative_to(root).as_posix(), full


def load_directory(
    directory: str | os.PathLike[str],
    limits: IngestLimits | None = None,
    allowed_roots: list[Path] | None = None,
) -> Repository:
    limits = limits or IngestLimits()
    root = check_path_allowed(Path(directory), allowed_roots)
    if not root.is_dir():
        raise IngestError(f"Not a directory: {root}")
    collector = FileCollector(limits)
    for rel, full in _walk_files(root, collector.skipped):
        try:
            if collector.accept(rel, full.stat().st_size):
                collector.add(rel, full.read_bytes())
        except OSError:
            collector.skipped["unreadable"] += 1
    return collector.build(root.name, f"local:{root.name}")  # no absolute path: it leaks the home dir


def load_file(path: str | os.PathLike[str], allowed_roots: list[Path] | None = None) -> Repository:
    resolved = check_path_allowed(Path(path), allowed_roots)
    if not resolved.is_file():
        raise IngestError(f"Not a file: {resolved}")
    if resolved.suffix.lower() == ".zip":
        return load_zip(resolved.read_bytes(), resolved.stem)
    return load_uploads([(resolved.name, resolved.read_bytes())], name=resolved.name)


# --------------------------------------------------------------------------- uploads & zips


def _safe_member_path(name: str) -> str | None:
    """Normalise an archive member name; reject absolute or escaping paths."""
    name = name.replace("\\", "/")
    if name.startswith("/") or re.match(r"^[A-Za-z]:", name):
        return None
    normalized = posixpath.normpath(name)
    if normalized == ".." or normalized.startswith("../") or normalized == ".":
        return None
    return normalized


def _common_prefix_dir(names: list[str]) -> str:
    """GitHub zipballs wrap everything in ``owner-repo-sha/``; detect that folder."""
    tops = {n.split("/", 1)[0] for n in names if "/" in n}
    has_root_files = any("/" not in n for n in names)
    return f"{tops.pop()}/" if len(tops) == 1 and not has_root_files else ""


def _zip_members(archive: zipfile.ZipFile, skipped: Counter[str]) -> list[tuple[str, zipfile.ZipInfo]]:
    members = []
    for info in archive.infolist():
        if info.is_dir():
            continue
        path = _safe_member_path(info.filename)
        if path is None:
            skipped["unsafe_path"] += 1
            continue
        members.append((path, info))
    prefix = _common_prefix_dir([path for path, _ in members])
    return [(path[len(prefix):], info) for path, info in members]


def load_zip(data: bytes, name: str, limits: IngestLimits | None = None, origin: str = "upload") -> Repository:
    """Read an archive entirely in memory. Nothing is extracted to disk, so a
    malicious member path (zip-slip) has nowhere to write."""
    limits = limits or IngestLimits()
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise IngestError("The uploaded file is not a valid zip archive.") from exc
    collector = FileCollector(limits)
    with archive:
        for rel, info in _zip_members(archive, collector.skipped):
            if in_ignored_dir(rel) or not collector.accept(rel, info.file_size):
                continue
            try:
                with archive.open(info) as handle:
                    # The header's size can lie: never read more than the limit + 1 byte.
                    collector.add(rel, handle.read(limits.max_file_bytes + 1))
            except (zipfile.BadZipFile, RuntimeError, NotImplementedError):  # corrupt / encrypted
                collector.skipped["unreadable"] += 1
    return collector.build(name, origin)


def load_uploads(uploads: list[tuple[str, bytes]], name: str = "upload") -> Repository:
    """Load files uploaded through the UI. A single .zip upload is expanded."""
    if len(uploads) == 1 and uploads[0][0].lower().endswith(".zip"):
        filename, data = uploads[0]
        return load_zip(data, filename.rsplit(".", 1)[0])
    collector = FileCollector(IngestLimits())
    for filename, data in uploads:
        safe = _safe_member_path(posixpath.basename(filename.replace("\\", "/")))
        if safe and collector.accept(safe, len(data)):
            collector.add(safe, data)
    return collector.build(name, "upload")


def load_target(target: str, allowed_roots: list[Path] | None = None) -> Repository:
    """Resolve a CLI-style target: GitHub URL, directory, zip or single file."""
    if target.startswith(("http://", "https://")):
        from auditor.github import fetch_github_repo  # github.py builds on this module

        return fetch_github_repo(target, token=os.getenv("GITHUB_TOKEN"))
    path = Path(target)
    if path.is_dir():
        return load_directory(path, allowed_roots=allowed_roots)
    if path.is_file():
        return load_file(path, allowed_roots=allowed_roots)
    raise IngestError(f"Target not found: {target}")


def render_tree(repo: Repository, max_entries: int = 400) -> str:
    """Plain-text directory tree of the files that will be audited."""
    lines = [f"{repo.name}/"]
    seen_dirs: set[str] = set()
    for count, file in enumerate(repo.files):
        if count >= max_entries:
            lines.append(f"... and {len(repo.files) - max_entries} more files")
            break
        parts = file.path.split("/")
        for depth in range(1, len(parts)):
            directory = "/".join(parts[:depth])
            if directory not in seen_dirs:
                seen_dirs.add(directory)
                lines.append(f"{'  ' * depth}{parts[depth - 1]}/")
        lines.append(f"{'  ' * len(parts)}{parts[-1]}")
    return "\n".join(lines)
