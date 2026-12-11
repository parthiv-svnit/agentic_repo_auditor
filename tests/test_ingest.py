from __future__ import annotations

import io
import os
import zipfile
from pathlib import Path

import pytest

from auditor.ingest import (
    IngestError,
    IngestLimits,
    is_test_path,
    load_directory,
    load_uploads,
    load_zip,
    render_tree,
)


def make_zip(members: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, data in members.items():
            archive.writestr(name, data)
    return buffer.getvalue()


def test_directory_scan_filters_noise(vulnerable_dir: Path):
    repo = load_directory(vulnerable_dir)
    paths = {f.path for f in repo.files}
    assert {"app.py", "web/frontend.js", "Dockerfile", ".github/workflows/triage.yml", ".env", ".gitignore"} <= paths
    assert not any(p.startswith(("node_modules/", "venv/")) for p in paths)
    assert "package-lock.json" not in paths and "logo.png" not in paths
    assert repo.skipped["lockfile"] == 1 and repo.skipped["unsupported_type"] >= 1
    assert repo.origin == "local:project"  # never the absolute path (it contains the home dir)


def test_binary_and_oversized_files_are_skipped(tmp_path: Path):
    (tmp_path / "blob.py").write_bytes(b"\x00\x01binary")
    (tmp_path / "big.py").write_text("x = 1\n" * 50)
    (tmp_path / "ok.py").write_text("print('hi')\n")
    repo = load_directory(tmp_path, limits=IngestLimits(max_file_bytes=100))
    assert [f.path for f in repo.files] == ["ok.py"]
    assert repo.skipped == {"binary": 1, "too_large": 1}


def test_allowed_roots_are_enforced(tmp_path: Path):
    inside, outside = tmp_path / "workspace", tmp_path / "secret"
    for folder in (inside, outside):
        folder.mkdir()
        (folder / "a.py").write_text("x = 1\n")
    assert load_directory(inside, allowed_roots=[inside.resolve()]).files
    with pytest.raises(IngestError, match="restricted"):
        load_directory(outside, allowed_roots=[inside.resolve()])
    with pytest.raises(IngestError, match="restricted"):
        load_directory(inside / ".." / "secret", allowed_roots=[inside.resolve()])


def test_symlinks_are_not_followed(tmp_path: Path):
    target = tmp_path / "outside.py"
    target.write_text("x = 1\n")
    root = tmp_path / "repo"
    root.mkdir()
    (root / "real.py").write_text("y = 2\n")
    try:
        os.symlink(target, root / "link.py")
    except (OSError, NotImplementedError):
        pytest.skip("creating symlinks needs extra privileges on this platform")
    repo = load_directory(root)
    assert [f.path for f in repo.files] == ["real.py"] and repo.skipped["symlink"] == 1


def test_zip_is_read_in_memory_and_github_prefix_is_stripped():
    data = make_zip({
        "owner-repo-abc123/src/app.py": b"print('x')\n",
        "owner-repo-abc123/node_modules/x/index.js": b"eval(x)\n",
        "owner-repo-abc123/README.md": b"# hi\n",
    })
    repo = load_zip(data, "repo")
    assert [f.path for f in repo.files] == ["README.md", "src/app.py"]


def test_zip_slip_and_absolute_paths_are_rejected():
    data = make_zip({"../../evil.py": b"x = 1\n", "/etc/passwd.py": b"x\n", "C:/win.py": b"x\n", "ok.py": b"x = 1\n"})
    repo = load_zip(data, "archive")
    assert [f.path for f in repo.files] == ["ok.py"]
    assert repo.skipped["unsafe_path"] == 3


def test_zip_size_limits_guard_against_bombs():
    data = make_zip({"a.py": b"a" * 5000, "b.py": b"b" * 5000, "c.py": b"c" * 10})
    repo = load_zip(data, "bomb", IngestLimits(max_file_bytes=6000, max_total_bytes=6000))
    assert len(repo.files) == 2 and repo.skipped["total_size_limit"] == 1
    with pytest.raises(IngestError):
        load_zip(b"not a zip", "x")


def test_uploads_use_basenames_and_expand_a_single_zip():
    repo = load_uploads([("../../a.py", b"x = 1\n"), ("b.js", b"let y = 2;\n")])
    assert [f.path for f in repo.files] == ["a.py", "b.js"]
    assert load_uploads([("bundle.zip", make_zip({"c.py": b"z = 3\n"}))]).name == "bundle"


def test_render_tree(vulnerable_dir: Path):
    tree = render_tree(load_directory(vulnerable_dir))
    assert tree.splitlines()[0] == "project/"
    assert "  web/" in tree and "    frontend.js" in tree


def test_is_test_path():
    assert is_test_path("tests/test_app.py") and is_test_path("src/app.test.ts") and is_test_path("conftest.py")
    assert not is_test_path("src/attestation.py")
