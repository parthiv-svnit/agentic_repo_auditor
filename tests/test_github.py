"""Selective GitHub fetching, tested against a fake HTTP layer (no network)."""

from __future__ import annotations

import http.client
import json
from email.message import Message

import pytest

from auditor.github import API, RAW, GitHubClient, fetch_github_repo, parse_github_url, plan_files
from auditor.ingest import IngestError, IngestLimits

SHA = "1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b"


def tree_entry(path: str, size: int = 100, kind: str = "blob") -> dict:
    return {"path": path, "type": kind, "size": size}


class FakeGitHub(GitHubClient):
    """Serves canned responses by URL and records what was requested."""

    def __init__(self, tree: list[dict], files: dict[str, bytes], meta: dict | None = None,
                 truncated: bool = False) -> None:
        super().__init__(token="test")
        self.requested: list[str] = []
        self.responses: dict[str, bytes] = {
            f"{API}/repos/acme/shop": json.dumps(meta or {"default_branch": "main", "private": False}).encode(),
            f"{API}/repos/acme/shop/commits/main": json.dumps({"sha": SHA}).encode(),
            f"{API}/repos/acme/shop/git/trees/{SHA}?recursive=1": json.dumps(
                {"tree": tree, "truncated": truncated}).encode(),
        }
        for path, data in files.items():
            self.responses[f"{RAW}/acme/shop/{SHA}/{path}"] = data

    def _request(self, url: str, accept: str, limit: int) -> bytes:
        self.requested.append(url)
        if url not in self.responses:
            raise IngestError("missing")
        return self.responses[url][:limit + 1]


def test_downloads_only_auditable_files_pinned_to_a_commit():
    tree = [
        tree_entry("app.py"), tree_entry("src/util.js"), tree_entry("docs/guide.md"),
        tree_entry("assets/hero.png", 9_000_000), tree_entry("data/huge.csv", 400_000_000),
        tree_entry("node_modules/x/index.js"), tree_entry("package-lock.json", 2_000_000),
        tree_entry("vendor/lib.go"), tree_entry("libs/sub", kind="commit"),
    ]
    files = {"app.py": b"print('hi')\n", "src/util.js": b"let x = 1;\n", "docs/guide.md": b"# Guide\n"}
    client = FakeGitHub(tree, files)
    repo = fetch_github_repo("https://github.com/acme/shop", client=client)
    assert [f.path for f in repo.files] == ["app.py", "docs/guide.md", "src/util.js"]
    assert repo.origin == f"github:acme/shop@{SHA[:7]}"
    assert not any("hero.png" in u or "huge.csv" in u or "node_modules" in u for u in client.requested)
    assert repo.skipped["ignored_dir"] == 2 and repo.skipped["lockfile"] == 1


def test_byte_and_file_budgets_prefer_source_over_tests():
    tree = [tree_entry("tests/test_a.py", 400), tree_entry("pkg/deep/mod.py", 400), tree_entry("main.py", 400)]
    plan = plan_files(tree, IngestLimits(max_files=10, max_total_bytes=900))
    assert plan.selected == ["main.py", "pkg/deep/mod.py"]
    assert plan.skipped["budget_limit"] == 1 and plan.selected_bytes == 800


def test_large_repositories_no_longer_fail():
    """Regression: v2.0 refused any repository whose archive exceeded 50 MB."""
    tree = [tree_entry(f"media/clip_{i}.mp4", 90_000_000) for i in range(20)] + [tree_entry("app.py")]
    repo = fetch_github_repo("https://github.com/acme/shop", client=FakeGitHub(tree, {"app.py": b"x = 1\n"}))
    assert [f.path for f in repo.files] == ["app.py"]


def test_truncated_trees_and_failed_downloads_are_reported():
    tree = [tree_entry("a.py"), tree_entry("b.py")]
    repo = fetch_github_repo("https://github.com/acme/shop", client=FakeGitHub(tree, {"a.py": b"x = 1\n"},
                                                                               truncated=True))
    assert repo.skipped["tree_truncated"] == 1 and repo.skipped["unreadable"] == 1


def test_private_repositories_are_rejected():
    client = FakeGitHub([], {}, meta={"default_branch": "main", "private": True})
    with pytest.raises(IngestError, match="Private"):
        fetch_github_repo("https://github.com/acme/shop", client=client)


class FakeConnection:
    """Stands in for http.client.HTTPSConnection; replays scripted responses."""

    script: list = []
    opened: list[str] = []

    def __init__(self, host: str, timeout: float) -> None:
        self.host = host
        FakeConnection.opened.append(host)

    def request(self, method: str, path: str, headers: dict) -> None:
        self.path = path

    def getresponse(self):
        item = FakeConnection.script.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    def close(self) -> None:
        pass


class FakeResponse:
    def __init__(self, status: int, body: bytes = b"", headers: dict | None = None) -> None:
        self.status = status
        self._body = body
        self.headers = Message()
        for key, value in (headers or {}).items():
            self.headers[key] = value
        self.will_close = False

    def read(self, amount: int) -> bytes:
        return self._body[:amount]

    def getheader(self, name: str, default=None):
        return self.headers.get(name, default)


@pytest.fixture
def fake_http(monkeypatch: pytest.MonkeyPatch):
    FakeConnection.script = []
    FakeConnection.opened = []
    monkeypatch.setattr("auditor.github.http.client.HTTPSConnection", FakeConnection)
    monkeypatch.setattr("auditor.github.time.sleep", lambda s: None)
    return FakeConnection


def test_connections_are_reused(fake_http):
    fake_http.script = [FakeResponse(200, b'{"a": 1}'), FakeResponse(200, b'{"b": 2}')]
    client = GitHubClient()
    assert client.api("/one") == {"a": 1} and client.api("/two") == {"b": 2}
    assert fake_http.opened == ["api.github.com"]  # one TLS connection for both requests


def test_transient_failures_are_retried(fake_http):
    fake_http.script = [http.client.IncompleteRead(b"partial"), FakeResponse(502), FakeResponse(200, b'{"ok": 1}')]
    assert GitHubClient().api("/x") == {"ok": 1}


def test_redirects_are_followed_only_within_github(fake_http):
    fake_http.script = [FakeResponse(301, headers={"location": "https://api.github.com/repositories/42"}),
                        FakeResponse(200, b'{"renamed": true}')]
    assert GitHubClient().api("/repos/old/name") == {"renamed": True}
    fake_http.script = [FakeResponse(302, headers={"location": "https://169.254.169.254/latest/meta-data"})]
    with pytest.raises(IngestError, match="redirect away from GitHub"):
        GitHubClient().api("/repos/x/y")


def test_revoked_tokens_fall_back_to_anonymous_access(fake_http):
    fake_http.script = [FakeResponse(401), FakeResponse(200, b'{"public": true}')]
    client = GitHubClient(token="revoked")
    assert client.api("/repos/acme/shop") == {"public": True} and client.token is None


def test_rate_limit_errors_explain_the_reset_time(fake_http):
    headers = {"x-ratelimit-remaining": "0", "x-ratelimit-reset": "1700000000"}
    fake_http.script = [FakeResponse(403, headers=headers)]
    with pytest.raises(IngestError, match="rate limit reached; it resets at 22:13 UTC"):
        GitHubClient().api("/repos/acme/shop")


@pytest.mark.parametrize(("url", "expected"), [
    ("https://github.com/psf/requests", ("psf", "requests", None)),
    ("https://github.com/psf/requests.git", ("psf", "requests", None)),
    ("https://www.github.com/psf/requests/", ("psf", "requests", None)),
    ("https://github.com/psf/requests/tree/feature/x", ("psf", "requests", "feature/x")),
])
def test_parse_github_url(url: str, expected: tuple):
    ref = parse_github_url(url)
    assert (ref.owner, ref.repo, ref.ref) == expected


@pytest.mark.parametrize("url", [
    "http://github.com/psf/requests",  # plain http
    "https://github.com.evil.example/psf/requests",  # look-alike host
    "https://evil.example/github.com/psf/requests",
    "https://github.com/psf",  # no repository
    "https://user@github.com/psf/requests",
    "https://github.com/psf/requests?x=https://internal",
    "file:///etc/passwd",
])
def test_parse_github_url_rejects_everything_else(url: str):
    with pytest.raises(IngestError):
        parse_github_url(url)
