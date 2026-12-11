"""Fetch only the auditable files of a public GitHub repository.

v1/v2.0 downloaded the whole repository archive and failed on anything over
50 MB, which rules out many real projects: images, datasets, vendored
dependencies and build output make archives large even when the source code
is small. Instead:

1. resolve the branch to a commit SHA, so every file comes from the same
   snapshot and the report is reproducible (``github:owner/repo@1a2b3c4``);
2. list the whole tree with one Git Trees API call (paths and sizes, no content);
3. apply the same filters as local scans (ignored dirs, lockfiles, binaries,
   unsupported types, per-file size) *before* downloading anything;
4. pick files within a file-count and byte budget, non-test and shallow paths first;
5. download just those files in parallel from raw.githubusercontent.com.

A 400 MB repository with 5 MB of source code costs ~5 MB of transfer.
URLs are always rebuilt from a validated ``owner/repo`` pair against fixed
hosts, so user input can never point the server elsewhere (SSRF).
"""

from __future__ import annotations

import http.client
import json
import re
import threading
import time
import urllib.parse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, datetime

from auditor.ingest import FileCollector, IngestError, IngestLimits, in_ignored_dir, is_test_path, skip_reason
from auditor.models import Repository

API = "https://api.github.com"
RAW = "https://raw.githubusercontent.com"
REMOTE_LIMITS = IngestLimits(max_files=1_000, max_total_bytes=20_000_000)
ALLOWED_HOSTS = frozenset({"api.github.com", "raw.githubusercontent.com"})
MAX_REDIRECTS = 3
MAX_API_BYTES = 40_000_000  # recursive trees of huge repositories can be tens of MB
FETCH_WORKERS = 24
RETRIES = 2

_GITHUB_URL = re.compile(
    r"^https://(?:www\.)?github\.com/"
    r"(?P<owner>[A-Za-z0-9](?:[A-Za-z0-9-]{0,38}))/"
    r"(?P<repo>[A-Za-z0-9._-]{1,100}?)(?:\.git)?"
    r"(?:/tree/(?P<ref>[A-Za-z0-9._/-]{1,200}))?/?$"
)


@dataclass(frozen=True)
class GitHubRef:
    owner: str
    repo: str
    ref: str | None = None

    def __str__(self) -> str:
        return f"{self.owner}/{self.repo}" + (f"@{self.ref}" if self.ref else "")


def parse_github_url(url: str) -> GitHubRef:
    match = _GITHUB_URL.match(url.strip())
    if not match or match["repo"] in {".", ".."}:
        raise IngestError("Enter a public GitHub repository URL such as https://github.com/owner/repo")
    return GitHubRef(match["owner"], match["repo"], match["ref"])


def _quote_path(path: str) -> str:
    return urllib.parse.quote(path, safe="/")


def _status_error(status: int, headers: http.client.HTTPMessage) -> IngestError:
    if status == 404:
        return IngestError("Repository not found. Check the URL; private repositories are not supported.")
    if status in (403, 429) and headers.get("x-ratelimit-remaining") == "0":
        reset = headers.get("x-ratelimit-reset") or ""
        when = datetime.fromtimestamp(int(reset), UTC).strftime("%H:%M UTC") if reset.isdigit() else "later"
        return IngestError(f"GitHub API rate limit reached; it resets at {when}. Signing in raises the limit.")
    return IngestError(f"GitHub request failed (HTTP {status}).")


class _Retry(Exception):
    """Internal: a transient failure worth another attempt."""


class _Unauthorized(Exception):
    """Internal: GitHub rejected the token we sent."""


class GitHubClient:
    """Minimal GitHub client.

    * Keep-alive: each worker thread reuses one TLS connection per host, so a
      file costs one round trip instead of a TCP + TLS handshake as well.
    * Retries transient failures (5xx, dropped connections, truncated bodies).
    * Follows redirects (renamed repositories) only to GitHub's own hosts.
    * With a token, even one with no scopes, the API allows 5,000 requests/hour
      instead of 60/hour per IP address.
    """

    def __init__(self, token: str | None = None, timeout: float = 20.0) -> None:
        self.token = token
        self.timeout = timeout
        self._local = threading.local()

    def _connection(self, host: str) -> http.client.HTTPSConnection:
        pool = self._local.__dict__.setdefault("pool", {})
        if host not in pool:
            pool[host] = http.client.HTTPSConnection(host, timeout=self.timeout)
        return pool[host]

    def _discard(self, host: str) -> None:
        connection = self._local.__dict__.get("pool", {}).pop(host, None)
        if connection is not None:
            connection.close()

    def _fetch(self, url: str, headers: dict[str, str], limit: int) -> tuple[http.client.HTTPResponse, bytes]:
        parts = urllib.parse.urlsplit(url)
        if parts.scheme != "https" or parts.netloc not in ALLOWED_HOSTS:
            raise IngestError("Refusing to follow a redirect away from GitHub.")
        connection = self._connection(parts.netloc)
        connection.request("GET", parts.path + (f"?{parts.query}" if parts.query else ""), headers=headers)
        response = connection.getresponse()
        body = response.read(limit + 1)
        if len(body) > limit or response.will_close:
            self._discard(parts.netloc)  # partially read or server closing: cannot reuse
        return response, body

    def _get_once(self, url: str, headers: dict[str, str], limit: int) -> bytes:
        for _ in range(MAX_REDIRECTS + 1):
            response, body = self._fetch(url, headers, limit)
            location = response.getheader("location")
            if response.status in (301, 302, 307, 308) and location:
                url = urllib.parse.urljoin(url, location)  # validated against ALLOWED_HOSTS next round
                continue
            if response.status >= 500:
                raise _Retry(f"HTTP {response.status}")
            if response.status == 401 and "Authorization" in headers:
                raise _Unauthorized
            if response.status >= 400:
                raise _status_error(response.status, response.headers)
            return body
        raise IngestError("Too many redirects from GitHub.")

    def _request(self, url: str, accept: str, limit: int) -> bytes:
        headers = {"Accept": accept, "User-Agent": "agentic-repo-auditor", "X-GitHub-Api-Version": "2022-11-28"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        for attempt in range(RETRIES + 1):
            try:
                return self._get_once(url, headers, limit)
            except _Unauthorized:
                # A revoked or expired token: public repositories need none, so continue anonymously.
                self.token = None
                headers.pop("Authorization", None)
                return self._get_once(url, headers, limit)
            except (_Retry, http.client.HTTPException, OSError) as exc:
                self._discard(urllib.parse.urlsplit(url).netloc)
                if attempt == RETRIES:
                    raise IngestError(f"Could not reach GitHub ({exc}).") from exc
            time.sleep(0.5 * 2**attempt)
        raise IngestError("Could not reach GitHub.")  # pragma: no cover

    def api(self, path: str) -> dict:
        data = self._request(f"{API}{path}", "application/vnd.github+json", MAX_API_BYTES)
        if len(data) > MAX_API_BYTES:
            raise IngestError("The repository listing is too large to audit.")
        return json.loads(data)

    def raw(self, ref: GitHubRef, commit: str, path: str, limit: int) -> bytes:
        return self._request(f"{RAW}/{ref.owner}/{ref.repo}/{commit}/{_quote_path(path)}", "*/*", limit)


@dataclass
class FetchPlan:
    selected: list[str]
    skipped: Counter[str]
    selected_bytes: int


def plan_files(entries: list[dict], limits: IngestLimits) -> FetchPlan:
    """Choose which tree entries to download, using metadata only."""
    skipped: Counter[str] = Counter()
    candidates: list[tuple[str, int]] = []
    for entry in entries:
        if entry.get("type") != "blob":
            continue
        path, size = entry["path"], int(entry.get("size") or 0)
        reason = "ignored_dir" if in_ignored_dir(path) else skip_reason(path, size, limits)
        if reason:
            skipped[reason] += 1
        else:
            candidates.append((path, size))
    candidates.sort(key=lambda c: (is_test_path(c[0]), c[0].count("/"), c[0]))
    selected: list[str] = []
    total = 0
    for path, size in candidates:
        if len(selected) >= limits.max_files or total + size > limits.max_total_bytes:
            skipped["budget_limit"] += 1
            continue
        selected.append(path)
        total += size
    return FetchPlan(selected, skipped, total)


def resolve_commit(client: GitHubClient, ref: GitHubRef) -> tuple[str, str]:
    """Return (branch or ref name, commit SHA). Rejects private repositories."""
    meta = client.api(f"/repos/{ref.owner}/{ref.repo}")
    if meta.get("private"):
        raise IngestError("Private repositories are not supported.")
    branch = ref.ref or meta.get("default_branch") or "main"
    commit = client.api(f"/repos/{ref.owner}/{ref.repo}/commits/{_quote_path(branch)}")
    return branch, commit["sha"]


def fetch_github_repo(url: str, token: str | None = None, limits: IngestLimits | None = None,
                      client: GitHubClient | None = None) -> Repository:
    limits = limits or REMOTE_LIMITS
    ref = parse_github_url(url)
    client = client or GitHubClient(token)
    _, commit = resolve_commit(client, ref)
    tree = client.api(f"/repos/{ref.owner}/{ref.repo}/git/trees/{commit}?recursive=1")
    plan = plan_files(tree.get("tree", []), limits)
    if tree.get("truncated"):
        plan.skipped["tree_truncated"] += 1  # GitHub caps listings of enormous repositories

    def download(path: str) -> tuple[str, bytes | None]:
        try:
            return path, client.raw(ref, commit, path, limits.max_file_bytes)
        except IngestError:
            return path, None

    collector = FileCollector(limits)
    collector.skipped.update(plan.skipped)
    with ThreadPoolExecutor(max_workers=FETCH_WORKERS) as pool:
        for path, data in pool.map(download, plan.selected):
            if data is None:
                collector.skipped["unreadable"] += 1
            else:
                collector.add(path, data)
    return collector.build(ref.repo, f"github:{ref.owner}/{ref.repo}@{commit[:7]}")
