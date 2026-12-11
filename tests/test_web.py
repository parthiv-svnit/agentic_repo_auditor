"""Web app: auth, CSRF, headers, audit lifecycle, quotas, sharing (no network)."""

from __future__ import annotations

import io
import json
import sqlite3
import threading
import time
import zipfile
from pathlib import Path

import pytest

pytest.importorskip("fastapi")
from conftest import make_repo
from fastapi.testclient import TestClient

from auditor.ingest import IngestError
from auditor.pipeline import run_audit
from web import auth
from web.config import Settings
from web.db import Store
from web.main import create_app

SAME_ORIGIN = {"Origin": "http://testserver"}
REPO_URL = "https://github.com/acme/shop"


class FakeRunner:
    """Records each request and returns a real (static) report for a tiny repo."""

    def __init__(self) -> None:
        self.requests = []
        self.gate: threading.Event | None = None

    def __call__(self, request, progress):
        self.requests.append(request)
        progress("static", "Running static analysis")
        if self.gate is not None:
            self.gate.wait(timeout=10)
        if request.target.endswith("/missing"):
            raise IngestError("Repository not found.")
        if request.ai and request.api_key:
            progress("agents", "Agents are reviewing")  # where the real pipeline starts spending tokens
        return run_audit(make_repo({"app.py": "import os\nos.system(cmd)\n"}, name="shop"), progress=progress)


def build(tmp_path: Path, **overrides) -> tuple[TestClient, FakeRunner]:
    # auditor: ignore[secret.hardcoded-credential] test fixture, not a real secret
    settings = Settings(db_path=tmp_path / "test.db", groq_api_key="server-key",
                        daily_audits=4, daily_ai_audits=1, max_workers=1, max_upload_mb=1)
    settings = Settings(**{**settings.__dict__, **overrides})
    runner = FakeRunner()
    client = TestClient(create_app(settings, runner=runner))
    return client, runner


@pytest.fixture
def web(tmp_path: Path):
    client, runner = build(tmp_path)
    with client:
        yield client, runner


def login(client: TestClient) -> None:
    """Sign in as a fresh guest (each guest is a private account)."""
    assert client.post("/auth/guest", headers=SAME_ORIGIN).status_code == 201


def register(client: TestClient, email: str = "ada@example.com", password: str = "correct-horse-42", **extra):
    return client.post("/auth/register", json={"email": email, "password": password, **extra}, headers=SAME_ORIGIN)


def signin(client: TestClient, email: str = "ada@example.com", password: str = "correct-horse-42"):
    return client.post("/auth/login", json={"email": email, "password": password}, headers=SAME_ORIGIN)


def wait_done(client: TestClient, audit_id: str) -> dict:
    for _ in range(200):
        audit = client.get(f"/api/audits/{audit_id}").json()
        if audit["status"] in ("done", "failed"):
            return audit
        time.sleep(0.05)
    raise AssertionError("audit did not finish")


def start(client: TestClient, **body) -> str:
    response = client.post("/api/audits", json={"github_url": REPO_URL, **body}, headers=SAME_ORIGIN)
    assert response.status_code == 202, response.text
    return response.json()["id"]


# ---------------------------------------------------------------- pages & headers


def test_pages_are_served_with_strict_security_headers(web):
    client, _ = web
    for path in ("/", "/login", "/app", "/r/sample"):
        response = client.get(path)
        assert response.status_code == 200 and "text/html" in response.headers["content-type"]
        csp = response.headers["content-security-policy"]
        assert "script-src 'self'" in csp and "unsafe-inline" not in csp and "frame-ancestors 'none'" in csp
        assert response.headers["x-frame-options"] == "DENY"
        assert response.headers["x-content-type-options"] == "nosniff"
    assert "cdn.jsdelivr.net" in client.get("/api/docs").headers["content-security-policy"]
    assert client.get("/static/css/style.css").headers["cache-control"] == "no-cache"
    assert client.get("/healthz").json()["status"] == "ok"


def test_cross_site_requests_are_blocked(web):
    client, _ = web
    assert client.post("/auth/guest", headers={"Origin": "https://evil.example"}).status_code == 403
    assert client.post("/auth/guest", headers={"Sec-Fetch-Site": "cross-site"}).status_code == 403
    assert client.post("/auth/guest", headers=SAME_ORIGIN).status_code == 201


# ---------------------------------------------------------------- auth


def test_anonymous_users_see_features_but_cannot_audit(web):
    client, _ = web
    me = client.get("/api/me").json()
    assert me["user"] is None and me["features"] == {"github_login": False, "password_login": True,
                                                     "guest_login": True, "server_ai": True, "max_upload_mb": 1}
    assert client.post("/api/audits", json={"github_url": REPO_URL}, headers=SAME_ORIGIN).status_code == 401


def test_sessions_are_server_side_and_logout_revokes_them(web, tmp_path):
    client, _ = web
    login(client)
    token = client.cookies.get(auth.SESSION_COOKIE)
    assert client.get("/api/me").json()["user"]["provider"] == "guest"
    stored = sqlite3.connect(tmp_path / "test.db").execute("SELECT token_hash FROM sessions").fetchall()
    assert stored and all(token not in row[0] for row in stored)  # only the hash is kept
    assert client.post("/auth/logout", headers=SAME_ORIGIN).status_code == 204
    replay = TestClient(client.app)
    replay.cookies.set(auth.SESSION_COOKIE, token)
    assert replay.get("/api/me").json()["user"] is None  # the old cookie is dead server-side


def test_email_registration_and_sign_in(web, tmp_path):
    client, _ = web
    created = register(client, name="Ada Lovelace")
    assert created.status_code == 201 and created.json()["user"]["email"] == "ada@example.com"
    assert client.get("/api/me").json()["user"]["name"] == "Ada Lovelace"
    stored = sqlite3.connect(tmp_path / "test.db").execute("SELECT password_hash FROM credentials").fetchone()[0]
    assert stored.startswith("scrypt$") and "correct-horse-42" not in stored
    client.post("/auth/logout", headers=SAME_ORIGIN)

    fresh = TestClient(client.app)
    assert register(fresh, email=" ADA@example.com ").status_code == 409  # normalised duplicate
    wrong = signin(fresh, password="wrong-password-1")
    unknown = signin(fresh, email="nobody@example.com")
    assert wrong.status_code == unknown.status_code == 401
    assert wrong.json()["detail"] == unknown.json()["detail"] == "Incorrect email or password."  # no enumeration
    assert signin(fresh, email="Ada@Example.com").status_code == 200
    assert fresh.get("/api/me").json()["user"]["email"] == "ada@example.com"


@pytest.mark.parametrize(("email", "password", "message"), [
    ("not-an-email", "correct-horse-42", "valid email"),
    ("ada@example.com", "short", "at least 8"),
    ("ada@example.com", "password123", "too common"),
    ("ada@example.com", "aaaaaaaaaaaa", "repetitive"),
    ("ada@example.com", "ada@example.com", "email address"),
])
def test_registration_validates_input(web, email, password, message):
    client, _ = web
    response = register(client, email=email, password=password)
    assert response.status_code == 400 and message in response.json()["detail"]


def test_failed_logins_are_throttled(web):
    client, _ = web
    register(client)
    client.post("/auth/logout", headers=SAME_ORIGIN)
    attacker = TestClient(client.app)
    for _ in range(5):
        # auditor: ignore[secret.hardcoded-credential] test fixture, not a real secret
        assert signin(attacker, password="guess-number-x").status_code == 401
    blocked = signin(attacker)  # even the right password is refused during the lockout
    assert blocked.status_code == 429 and "15 minutes" in blocked.json()["detail"]


def test_guests_are_private_and_capped_per_network(tmp_path):
    client, _ = build(tmp_path, signups_per_ip_per_day=2)
    with client:
        login(client)
        other = TestClient(client.app)
        login(other)
        assert client.get("/api/me").json()["user"]["login"] != other.get("/api/me").json()["user"]["login"]
        third = TestClient(client.app).post("/auth/guest", headers=SAME_ORIGIN)
        assert third.status_code == 429


def test_guest_can_save_account_and_keep_audits(web):
    client, _ = web
    login(client)
    audit_id = wait_done(client, start(client, ai=False))["id"]
    upgraded = register(client, email="grace@example.com")
    assert upgraded.status_code == 201 and upgraded.json()["user"]["provider"] == "password"
    assert [a["id"] for a in client.get("/api/audits").json()["audits"]] == [audit_id]
    assert register(client, email="other@example.com").status_code == 400  # already a full account


def test_password_change_signs_out_other_sessions(web):
    client, _ = web
    register(client)
    laptop = TestClient(client.app)
    signin(laptop)
    change = client.post("/api/account/password", headers=SAME_ORIGIN,
                         # auditor: ignore[secret.hardcoded-credential] test fixture, not a real secret
                         json={"current_password": "correct-horse-42", "new_password": "new-secret-pass-7"})
    assert change.status_code == 204
    assert client.get("/api/me").json()["user"] is not None  # this session survives
    assert laptop.get("/api/me").json()["user"] is None  # the other one is revoked
    assert signin(TestClient(client.app), password="new-secret-pass-7").status_code == 200
    bad = client.post("/api/account/password", headers=SAME_ORIGIN,
                      # auditor: ignore[secret.hardcoded-credential] test fixture, not a real secret
                      json={"current_password": "wrong", "new_password": "another-pass-9"})
    assert bad.status_code == 400 and "current password" in bad.json()["detail"]


def test_account_deletion_removes_everything(web, tmp_path):
    client, _ = web
    register(client)
    wait_done(client, start(client, ai=False))
    assert client.delete("/api/account", headers=SAME_ORIGIN).status_code == 204
    db = sqlite3.connect(tmp_path / "test.db")
    assert db.execute("SELECT COUNT(*) FROM audits").fetchone()[0] == 0
    assert db.execute("SELECT COUNT(*) FROM credentials").fetchone()[0] == 0
    assert client.get("/api/me").json()["user"] is None


def test_login_methods_can_be_disabled(tmp_path):
    client, _ = build(tmp_path, password_login=False, guest_login=False)
    with client:
        assert register(client).status_code == 404
        assert client.post("/auth/guest", headers=SAME_ORIGIN).status_code == 404
        features = client.get("/api/me").json()["features"]
        assert not features["password_login"] and not features["guest_login"]


def test_github_oauth_flow(tmp_path, monkeypatch):
    client, _ = build(tmp_path, github_client_id="cid", github_client_secret="secret",
                      public_url="https://auditor.example")
    monkeypatch.setattr(auth, "exchange_code", lambda settings, code, redirect: "gho_token")
    monkeypatch.setattr(auth, "fetch_profile", lambda token: {"id": 1, "login": "octocat", "name": "Octo Cat",
                                                              "avatar_url": "https://avatars.githubusercontent.com/u/1"})
    with client:
        start_login = client.get("/auth/github/login", follow_redirects=False)
        assert start_login.status_code == 302
        location = start_login.headers["location"]
        assert location.startswith(auth.AUTHORIZE_URL) and "scope" not in location  # no permissions requested
        assert "redirect_uri=https%3A%2F%2Fauditor.example%2Fauth%2Fgithub%2Fcallback" in location
        state = start_login.cookies.get(auth.STATE_COOKIE) or client.cookies.get(auth.STATE_COOKIE)

        forged = client.get("/auth/github/callback?code=abc&state=forged", follow_redirects=False)
        assert forged.headers["location"] == "/login?error=state"

        client.cookies.set(auth.STATE_COOKIE, state, path="/auth")
        done = client.get(f"/auth/github/callback?code=abc&state={state}", follow_redirects=False)
        assert done.status_code == 303 and done.headers["location"] == "/app"
        assert "secure" in done.headers["set-cookie"].lower() and "httponly" in done.headers["set-cookie"].lower()
        client.cookies.set(auth.SESSION_COOKIE, done.cookies.get(auth.SESSION_COOKIE))
        assert client.get("/api/me").json()["user"]["login"] == "octocat"


# ---------------------------------------------------------------- audits


def test_audit_lifecycle_with_live_events(web):
    client, _ = web
    login(client)
    audit_id = start(client, ai=False)
    audit = wait_done(client, audit_id)
    assert audit["status"] == "done" and audit["report"]["target"] == "shop"
    assert audit["risk_level"] == "high" and audit["open_findings"] >= 1

    with client.stream("GET", f"/api/audits/{audit_id}/events") as stream:
        events = [json.loads(line[6:]) for line in stream.iter_lines() if line.startswith("data: ")]
    assert any(e["type"] == "progress" and e["stage"] == "static" for e in events)
    assert events[-1] == {**events[-1], "type": "end", "status": "done"}

    history = client.get("/api/audits").json()
    assert [a["id"] for a in history["audits"]] == [audit_id]
    assert client.delete(f"/api/audits/{audit_id}", headers=SAME_ORIGIN).status_code == 204
    assert client.get(f"/api/audits/{audit_id}").status_code == 404


def test_invalid_urls_and_failures_are_reported(web):
    client, _ = web
    login(client)
    bad = client.post("/api/audits", json={"github_url": "https://evil.example/x/y"}, headers=SAME_ORIGIN)
    assert bad.status_code == 400 and "GitHub" in bad.json()["detail"]
    failed = wait_done(client, start(client, github_url="https://github.com/acme/missing", ai=False))
    assert failed["status"] == "failed" and failed["error"] == "Repository not found."


def test_ai_key_selection_and_quotas(web):
    client, runner = web
    login(client)
    wait_done(client, start(client, ai=True))  # uses the shared server key
    assert runner.requests[-1].api_key == "server-key" and runner.requests[-1].server_key
    limited = client.post("/api/audits", json={"github_url": REPO_URL, "ai": True}, headers=SAME_ORIGIN)
    assert limited.status_code == 429 and "your own API key" in limited.json()["detail"]
    # auditor: ignore[secret.hardcoded-credential] test fixture, not a real secret
    wait_done(client, start(client, ai=True, api_key="gsk_mine_12345"))  # own key: no shared quota
    assert runner.requests[-1].api_key == "gsk_mine_12345" and not runner.requests[-1].server_key
    wait_done(client, start(client, ai=False))
    assert runner.requests[-1].api_key is None
    wait_done(client, start(client, ai=False))  # 4th audit of the day
    over = client.post("/api/audits", json={"github_url": REPO_URL, "ai": False}, headers=SAME_ORIGIN)
    assert over.status_code == 429 and "Daily audit limit" in over.json()["detail"]
    assert client.get("/api/me").json()["quota"]["audits_left"] == 0


def test_ai_quota_is_charged_only_once_the_agents_start(web):
    client, _ = web
    login(client)
    failed = wait_done(client, start(client, github_url="https://github.com/acme/missing", ai=True))
    assert failed["status"] == "failed"
    quota = client.get("/api/me").json()["quota"]
    assert quota["ai_audits_left"] == 1 and quota["audits_left"] == 3  # the attempt still counts as an audit
    assert wait_done(client, start(client, ai=True))["status"] == "done"
    assert client.get("/api/me").json()["quota"]["ai_audits_left"] == 0


def test_migration_charges_existing_ai_audits(tmp_path):
    db = sqlite3.connect(tmp_path / "test.db")
    db.executescript("""
        CREATE TABLE users (id INTEGER PRIMARY KEY);
        CREATE TABLE audits (id TEXT PRIMARY KEY, user_id INTEGER NOT NULL, target TEXT NOT NULL,
            source TEXT NOT NULL, ai INTEGER NOT NULL, ai_server_key INTEGER NOT NULL, status TEXT NOT NULL,
            error TEXT, created_at TEXT NOT NULL, finished_at TEXT, risk_level TEXT, security_score INTEGER,
            quality_score INTEGER, open_findings INTEGER, public INTEGER NOT NULL DEFAULT 0, report TEXT);
        INSERT INTO users (id) VALUES (1);
        INSERT INTO audits (id, user_id, target, source, ai, ai_server_key, status, created_at)
        VALUES ('done-ai', 1, 't', 'github', 1, 1, 'done', '2999-01-01T00:00:00+00:00'),
               ('failed-ai', 1, 't', 'github', 1, 1, 'failed', '2999-01-01T00:00:00+00:00');
    """)
    db.close()
    store = Store(tmp_path / "test.db")
    rows = dict(sqlite3.connect(tmp_path / "test.db").execute("SELECT id, ai_used FROM audits").fetchall())
    assert rows == {"done-ai": 1, "failed-ai": 0}
    assert store.count_server_ai_recent() == 1


def test_one_active_audit_per_user(web):
    client, runner = web
    login(client)
    runner.gate = threading.Event()
    first = start(client, ai=False)
    second = client.post("/api/audits", json={"github_url": REPO_URL, "ai": False}, headers=SAME_ORIGIN)
    assert second.status_code == 409
    runner.gate.set()
    assert wait_done(client, first)["status"] == "done"


def zip_bytes(files: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, data in files.items():
            archive.writestr(name, data)
    return buffer.getvalue()


def test_zip_uploads(web):
    client, runner = web
    login(client)
    headers = {**SAME_ORIGIN, "Content-Type": "application/zip", "X-Filename": "my%20project.zip"}
    accepted = client.post("/api/audits/upload?ai=false", content=zip_bytes({"a.py": b"x = 1\n"}), headers=headers)
    assert accepted.status_code == 202
    wait_done(client, accepted.json()["id"])
    assert runner.requests[-1].kind == "upload" and runner.requests[-1].target == "my project.zip"
    assert client.post("/api/audits/upload", content=b"not a zip", headers=headers).status_code == 400
    too_big = client.post("/api/audits/upload", content=b"PK\x03\x04" + b"0" * 1_100_000, headers=headers)
    assert too_big.status_code == 413


# ---------------------------------------------------------------- access control & sharing


def test_reports_are_private_until_shared(web):
    client, _ = web
    login(client)
    audit_id = wait_done(client, start(client, ai=False))["id"]
    store: Store = client.app.state.store
    other_user = store.upsert_user("github", "2", "mallory", None, None)
    other = TestClient(client.app)
    other.cookies.set(auth.SESSION_COOKIE, store.create_session(other_user.id, 1))
    anonymous = TestClient(client.app)

    assert other.get(f"/api/audits/{audit_id}").status_code == 404  # not 403: existence is not revealed
    assert other.get(f"/api/reports/{audit_id}").status_code == 404
    assert anonymous.get(f"/api/reports/{audit_id}/export?format=md").status_code == 404
    other_patch = other.patch(f"/api/audits/{audit_id}", json={"public": True}, headers=SAME_ORIGIN)
    assert other_patch.status_code == 404

    assert client.patch(f"/api/audits/{audit_id}", json={"public": True}, headers=SAME_ORIGIN).json()["public"]
    shared = anonymous.get(f"/api/reports/{audit_id}").json()
    assert shared["owner"] is False and shared["report"]["target"] == "shop"
    sarif = anonymous.get(f"/api/reports/{audit_id}/export?format=sarif")
    assert sarif.status_code == 200 and json.loads(sarif.text)["version"] == "2.1.0"
    assert "attachment" in sarif.headers["content-disposition"]


def test_sample_report_is_public(web):
    client, _ = web
    sample = client.get("/api/reports/sample").json()
    assert sample["sample"] is True and sample["report"]["mode"] == "hybrid"
    assert client.get("/api/reports/sample/export?format=md").text.startswith("# Audit report:")


def test_interrupted_audits_are_marked_failed_on_startup(tmp_path):
    store = Store(tmp_path / "test.db")
    user = store.upsert_user("github", "7", "octo", None, None)
    store.create_audit("stuck", user.id, REPO_URL, "github", ai=False, ai_server_key=False)
    client, _ = build(tmp_path)
    with client:
        audit = client.app.state.store.get_audit("stuck")
        assert audit["status"] == "failed" and "restart" in audit["error"]
        client.cookies.set(auth.SESSION_COOKIE, client.app.state.store.create_session(user.id, 1))
        with client.stream("GET", "/api/audits/stuck/events") as stream:
            lines = [line for line in stream.iter_lines() if line.startswith("data: ")]
        assert json.loads(lines[0][6:])["status"] == "failed"


def test_shared_ai_budget_has_a_global_cap(tmp_path):
    client, _ = build(tmp_path, global_daily_ai_audits=1, daily_ai_audits=5)
    with client:
        login(client)
        wait_done(client, start(client, ai=True))
        other = TestClient(client.app)
        login(other)
        capped = other.post("/api/audits", json={"github_url": REPO_URL, "ai": True}, headers=SAME_ORIGIN)
        assert capped.status_code == 429 and "shared AI budget" in capped.json()["detail"]
        assert other.get("/api/me").json()["quota"]["shared_ai_exhausted"] is True


def test_a_failing_database_write_still_ends_the_job(web, monkeypatch):
    client, _ = web
    login(client)

    def broken(*args, **kwargs):
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(client.app.state.store, "complete_audit", broken)
    audit_id = start(client, ai=False)
    job = client.app.state.jobs.get(audit_id)
    for _ in range(200):
        if job.finished_at is not None:
            break
        time.sleep(0.05)
    assert job.status == "failed"
    monkeypatch.undo()
    assert client.post("/api/audits", json={"github_url": REPO_URL, "ai": False},
                       headers=SAME_ORIGIN).status_code == 202  # not blocked by a phantom active job


def test_unknown_pages_get_html_and_api_gets_json(web):
    client, _ = web
    page = client.get("/no-such-page", headers={"Accept": "text/html"})
    assert page.status_code == 404 and "could not be found" in page.text
    api = client.get("/api/no-such-endpoint", headers={"Accept": "text/html"})
    assert api.status_code == 404 and api.json() == {"detail": "Not Found"}


def test_share_previews_use_the_public_url(tmp_path):
    client, _ = build(tmp_path, public_url="https://auditor.example")
    with client:
        html = client.get("/").text
        assert 'content="https://auditor.example/static/og.png"' in html and "%BASE_URL%" not in html


# ---------------------------------------------------------------- bring your own key, any provider


def test_provider_catalogue_lists_key_links(web):
    client, _ = web
    providers = {p["key"]: p for p in client.get("/api/providers").json()["providers"]}
    assert set(providers) == {"groq", "gemini", "openrouter", "openai", "anthropic"}  # no Ollama on a server
    assert all(p["key_url"].startswith("https://") for p in providers.values())
    assert providers["groq"]["shared_key"] and not providers["openai"]["shared_key"]


def test_own_keys_for_other_providers(web):
    client, runner = web
    login(client)
    # auditor: ignore[secret.hardcoded-credential] test fixture, not a real secret
    wait_done(client, start(client, ai=True, provider="anthropic", api_key="sk-ant-test-123456",
                            model="anthropic/claude-haiku-5-5"))
    request = runner.requests[-1]
    assert (request.provider, request.model, request.api_key) == ("anthropic", "anthropic/claude-haiku-5-5",
                                                                   "sk-ant-test-123456")
    assert not request.server_key
    audits = client.get("/api/audits").json()["audits"]
    assert audits[0]["provider"] == "anthropic"
    missing_key = client.post("/api/audits", json={"github_url": REPO_URL, "provider": "openai"}, headers=SAME_ORIGIN)
    assert missing_key.status_code == 400 and "Add your OpenAI API key" in missing_key.json()["detail"]


@pytest.mark.parametrize(("body", "message"), [
    ({"provider": "ollama", "api_key": "x" * 12}, "supported AI providers"),  # local-only provider
    # auditor: ignore[secret.hardcoded-credential] test fixture, not a real secret
    ({"provider": "openai", "api_key": "sk-test-1234", "model": "ollama/llama3"}, "start with 'openai/'"),  # SSRF
    ({"provider": "gemini", "api_key": "has spaces in it"}, "does not look valid"),
    # auditor: ignore[secret.hardcoded-credential] test fixture, not a real secret
    ({"provider": "groq", "api_key": "gsk_ok_123456", "model": "groq/../../etc"}, "not valid"),
])
def test_provider_choices_are_validated(web, body, message):
    client, runner = web
    login(client)
    response = client.post("/api/audits", json={"github_url": REPO_URL, **body}, headers=SAME_ORIGIN)
    assert response.status_code == 400 and message in response.json()["detail"]
    assert runner.requests == []


def test_key_testing_is_rate_limited(web, monkeypatch):
    client, _ = web
    login(client)
    seen = []
    monkeypatch.setattr("web.api.verify_credentials", lambda config: seen.append(config.model) or "ok")
    # auditor: ignore[secret.hardcoded-credential] test fixture, not a real secret
    body = {"provider": "gemini", "api_key": "AIza-test-123456"}
    first = client.post("/api/providers/test", json=body, headers=SAME_ORIGIN)
    assert first.json() == {"status": "ok", "provider": "Google Gemini", "model": "gemini/gemini-2.5-flash"}
    for _ in range(9):
        client.post("/api/providers/test", json=body, headers=SAME_ORIGIN)
    assert client.post("/api/providers/test", json=body, headers=SAME_ORIGIN).status_code == 429
    assert len(seen) == 10


def test_bad_keys_get_a_friendly_message(web, monkeypatch):
    client, _ = web
    login(client)

    def reject(config):
        raise ValueError("Google Gemini rejected this API key. Check that it is complete and active.")

    monkeypatch.setattr("web.api.verify_credentials", reject)
    # auditor: ignore[secret.hardcoded-credential] test fixture, not a real secret
    response = client.post("/api/providers/test", json={"provider": "gemini", "api_key": "AIza-wrong-1234"},
                           headers=SAME_ORIGIN)
    assert response.status_code == 400 and "rejected this API key" in response.json()["detail"]


def test_uploads_accept_provider_headers(web):
    client, runner = web
    login(client)
    headers = {**SAME_ORIGIN, "Content-Type": "application/zip", "X-Filename": "p.zip", "X-Provider": "openrouter",
               # auditor: ignore[secret.hardcoded-credential] test fixture, not a real secret
               "X-Api-Key": "sk-or-test-123456", "X-Model": "openrouter/meta-llama/llama-3.3-70b-instruct:free"}
    accepted = client.post("/api/audits/upload", content=zip_bytes({"a.py": b"x = 1\n"}), headers=headers)
    assert accepted.status_code == 202
    wait_done(client, accepted.json()["id"])
    assert (runner.requests[-1].provider, runner.requests[-1].api_key) == ("openrouter", "sk-or-test-123456")


# ---------------------------------------------------------------- cancel, compare, badge


def test_running_and_queued_audits_can_be_cancelled(web):
    client, runner = web
    login(client)
    runner.gate = threading.Event()
    audit_id = start(client, ai=False)
    accepted = client.post(f"/api/audits/{audit_id}/cancel", headers=SAME_ORIGIN)
    assert accepted.status_code == 202
    runner.gate.set()  # the runner reaches its next progress step and stops there
    audit = wait_done_any(client, audit_id)
    assert audit["status"] == "cancelled"
    assert client.post(f"/api/audits/{audit_id}/cancel", headers=SAME_ORIGIN).status_code == 409
    assert client.delete(f"/api/audits/{audit_id}", headers=SAME_ORIGIN).status_code == 204


def wait_done_any(client: TestClient, audit_id: str) -> dict:
    for _ in range(200):
        audit = client.get(f"/api/audits/{audit_id}").json()
        if audit["status"] in ("done", "failed", "cancelled"):
            return audit
        time.sleep(0.05)
    raise AssertionError("audit did not finish")


def test_comparison_with_the_previous_audit(web):
    client, _ = web
    login(client)
    first = wait_done(client, start(client, ai=False))
    assert first["comparison"] is None  # nothing to compare with yet

    def improved(request, progress):
        progress("static", "Running")
        return run_audit(make_repo({"app.py": "import subprocess\nsubprocess.run(['ls'])\n",
                                    "db.py": "import pickle\npickle.loads(b'')\n"}, name="shop"))

    client.app.state.jobs.runner = improved
    second = wait_done(client, start(client, ai=False))
    comparison = second["comparison"]
    assert comparison["previous_id"] == first["id"]
    assert [f["title"] for f in comparison["fixed"]] == ["OS command execution"]
    assert len(comparison["new"]) == 1 and comparison["unchanged"] == 0
    assert comparison["security"]["before"] == first["security_score"]


def test_badges_exist_only_for_public_reports(web):
    client, _ = web
    login(client)
    audit_id = wait_done(client, start(client, ai=False))["id"]
    anonymous = TestClient(client.app)
    assert anonymous.get(f"/api/reports/{audit_id}/badge.svg").status_code == 404
    client.patch(f"/api/audits/{audit_id}", json={"public": True}, headers=SAME_ORIGIN)
    badge = anonymous.get(f"/api/reports/{audit_id}/badge.svg")
    assert badge.status_code == 200 and badge.headers["content-type"].startswith("image/svg+xml")
    assert "security" in badge.text and "/100" in badge.text
    assert anonymous.get("/api/reports/sample/badge.svg").status_code == 200
