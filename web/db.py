"""SQLite persistence for users, sessions and audits.

SQLite (in WAL mode) is the right size for a single-instance deployment: no
extra service to run, transactional, and the whole state is one file that
can live on a persistent volume. Each operation opens its own connection,
which keeps the store safe to use from the web threads and audit workers.

Session tokens are never stored: the cookie carries a random token and the
database keeps only its SHA-256 hash, so a leaked database file cannot be
replayed as a login. Password hashes live in their own table (scrypt, see
``web.passwords``), apart from profile data.
"""

from __future__ import annotations

import hashlib
import secrets
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

from auditor.models import AuditReport

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    provider TEXT NOT NULL,
    provider_id TEXT NOT NULL,
    login TEXT NOT NULL,
    name TEXT,
    avatar_url TEXT,
    created_at TEXT NOT NULL,
    UNIQUE (provider, provider_id)
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    github_token TEXT,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audits (
    id TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    target TEXT NOT NULL,
    source TEXT NOT NULL,
    ai INTEGER NOT NULL,
    ai_server_key INTEGER NOT NULL,
    status TEXT NOT NULL,
    error TEXT,
    created_at TEXT NOT NULL,
    finished_at TEXT,
    risk_level TEXT,
    security_score INTEGER,
    quality_score INTEGER,
    open_findings INTEGER,
    public INTEGER NOT NULL DEFAULT 0,
    report TEXT
);
CREATE INDEX IF NOT EXISTS audits_by_user ON audits (user_id, created_at DESC);
CREATE TABLE IF NOT EXISTS credentials (
    user_id INTEGER PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    password_hash TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS auth_events (
    key TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS auth_events_by_key ON auth_events (key, created_at);
"""

AUDIT_COLUMNS = ("id, user_id, target, source, ai, provider, status, error, created_at, finished_at, risk_level, "
                 "security_score, quality_score, open_findings, public")
FINISHED = ("done", "failed", "cancelled")
# Columns added after the first release: (table, column, statements), applied on start-up when missing.
MIGRATIONS = (
    ("audits", "provider", ("ALTER TABLE audits ADD COLUMN provider TEXT",)),
    ("audits", "ai_used", (
        "ALTER TABLE audits ADD COLUMN ai_used INTEGER NOT NULL DEFAULT 0",
        # Audits from before the column existed: finished AI audits are assumed to have used the AI.
        "UPDATE audits SET ai_used = 1 WHERE ai = 1 AND status = 'done'",
    )),
)
KEEP_AUDITS_PER_USER = 50


def utcnow() -> datetime:
    return datetime.now(UTC)


def _iso(moment: datetime) -> str:
    return moment.isoformat(timespec="seconds")


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


@dataclass(frozen=True)
class User:
    id: int
    provider: str  # "github" | "password" | "guest"
    login: str
    name: str | None
    avatar_url: str | None
    created_at: str = ""
    email: str | None = None

    def public(self) -> dict:
        return {"login": self.login, "name": self.name or self.login, "avatar_url": self.avatar_url,
                "provider": self.provider, "email": self.email, "created_at": self.created_at}


def _user(row: sqlite3.Row) -> User:
    email = row["provider_id"] if row["provider"] == "password" else None
    return User(row["id"], row["provider"], row["login"], row["name"], row["avatar_url"], row["created_at"], email)


class Store:
    def __init__(self, path: Path) -> None:
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript(SCHEMA)
            for table, column, statements in MIGRATIONS:
                existing = {row["name"] for row in db.execute("SELECT name FROM pragma_table_info(?)", (table,))}
                if column not in existing:
                    for statement in statements:
                        db.execute(statement)

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(self.path, timeout=15)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys=ON")
        try:
            yield connection
            connection.commit()
        finally:
            connection.close()

    # ------------------------------------------------------------------ users & sessions

    def upsert_user(self, provider: str, provider_id: str, login: str, name: str | None,
                    avatar_url: str | None) -> User:
        with self._connect() as db:
            db.execute(
                "INSERT INTO users (provider, provider_id, login, name, avatar_url, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (provider, provider_id) DO UPDATE SET "
                "login = excluded.login, name = excluded.name, avatar_url = excluded.avatar_url",
                (provider, provider_id, login, name, avatar_url, _iso(utcnow())),
            )
            row = db.execute("SELECT * FROM users WHERE provider = ? AND provider_id = ?",
                             (provider, provider_id)).fetchone()
        return _user(row)

    def create_password_user(self, email: str, name: str, password_hash: str) -> User | None:
        """Create an email/password account; None if the email is already registered."""
        now = _iso(utcnow())
        with self._connect() as db:
            try:
                cursor = db.execute(
                    "INSERT INTO users (provider, provider_id, login, name, avatar_url, created_at) "
                    "VALUES ('password', ?, ?, ?, NULL, ?)", (email, email.split("@")[0], name, now))
            except sqlite3.IntegrityError:
                return None
            db.execute("INSERT INTO credentials VALUES (?, ?, ?)", (cursor.lastrowid, password_hash, now))
            row = db.execute("SELECT * FROM users WHERE id = ?", (cursor.lastrowid,)).fetchone()
        return _user(row)

    def upgrade_guest(self, user_id: int, email: str, name: str, password_hash: str) -> User | None:
        """Turn a guest into an email/password account in place, keeping its audits.
        None if the email is already registered."""
        with self._connect() as db:
            try:
                db.execute("UPDATE users SET provider = 'password', provider_id = ?, login = ?, name = ? "
                           "WHERE id = ? AND provider = 'guest'", (email, email.split("@")[0], name, user_id))
            except sqlite3.IntegrityError:
                return None
            db.execute("INSERT INTO credentials VALUES (?, ?, ?)", (user_id, password_hash, _iso(utcnow())))
            row = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        return _user(row)

    def password_login(self, email: str) -> tuple[User | None, str | None]:
        """(user, password hash) for an email, or (None, None) if there is no such account."""
        with self._connect() as db:
            row = db.execute(
                "SELECT u.*, c.password_hash FROM users u JOIN credentials c ON c.user_id = u.id "
                "WHERE u.provider = 'password' AND u.provider_id = ?", (email,)).fetchone()
        return (_user(row), row["password_hash"]) if row else (None, None)

    def password_hash(self, user_id: int) -> str | None:
        with self._connect() as db:
            row = db.execute("SELECT password_hash FROM credentials WHERE user_id = ?", (user_id,)).fetchone()
        return row["password_hash"] if row else None

    def set_password(self, user_id: int, password_hash: str, keep_session: str | None = None,
                     revoke_sessions: bool = True) -> None:
        """Store a new hash. A password *change* signs out every other session (revoke_sessions);
        a transparent re-hash with stronger parameters at login does not."""
        with self._connect() as db:
            db.execute("UPDATE credentials SET password_hash = ?, updated_at = ? WHERE user_id = ?",
                       (password_hash, _iso(utcnow()), user_id))
            if revoke_sessions:
                db.execute("DELETE FROM sessions WHERE user_id = ? AND token_hash != ?",
                           (user_id, hash_token(keep_session) if keep_session else ""))

    def create_guest_user(self) -> User:
        tag = secrets.token_hex(3)
        return self.upsert_user("guest", secrets.token_urlsafe(16), f"guest-{tag}", f"Guest {tag}", None)

    def prune_guests(self) -> int:
        """Guest accounts end with their last session; drop them (audits cascade)."""
        with self._connect() as db:
            cursor = db.execute(
                "DELETE FROM users WHERE provider = 'guest' AND id NOT IN "
                "(SELECT user_id FROM sessions WHERE expires_at >= ?)", (_iso(utcnow()),))
            return cursor.rowcount

    def delete_user(self, user_id: int) -> None:
        """Delete the account; sessions, credentials and audits cascade."""
        with self._connect() as db:
            db.execute("DELETE FROM users WHERE id = ?", (user_id,))

    # ------------------------------------------------------------------ throttling

    def record_event(self, key: str) -> None:
        with self._connect() as db:
            db.execute("DELETE FROM auth_events WHERE created_at < ?", (_iso(utcnow() - timedelta(days=1)),))
            db.execute("INSERT INTO auth_events VALUES (?, ?)", (key, _iso(utcnow())))

    def count_events(self, key: str, minutes: int) -> int:
        with self._connect() as db:
            return int(db.execute("SELECT COUNT(*) FROM auth_events WHERE key = ? AND created_at >= ?",
                                  (key, _iso(utcnow() - timedelta(minutes=minutes)))).fetchone()[0])

    def clear_events(self, key: str) -> None:
        with self._connect() as db:
            db.execute("DELETE FROM auth_events WHERE key = ?", (key,))

    def create_session(self, user_id: int, days: int, github_token: str | None = None) -> str:
        token = secrets.token_urlsafe(32)
        now = utcnow()
        with self._connect() as db:
            db.execute("DELETE FROM sessions WHERE expires_at < ?", (_iso(now),))
            db.execute("INSERT INTO sessions VALUES (?, ?, ?, ?, ?)",
                       (hash_token(token), user_id, github_token, _iso(now), _iso(now + timedelta(days=days))))
        return token

    def session(self, token: str) -> tuple[User, str | None] | None:
        with self._connect() as db:
            row = db.execute(
                "SELECT u.*, s.github_token, s.expires_at FROM sessions s JOIN users u ON u.id = s.user_id "
                "WHERE s.token_hash = ?", (hash_token(token),)).fetchone()
        if row is None or row["expires_at"] < _iso(utcnow()):
            return None
        return _user(row), row["github_token"]

    def delete_session(self, token: str) -> None:
        with self._connect() as db:
            db.execute("DELETE FROM sessions WHERE token_hash = ?", (hash_token(token),))

    # ------------------------------------------------------------------ audits

    def create_audit(self, audit_id: str, user_id: int, target: str, source: str, ai: bool,
                     ai_server_key: bool, provider: str | None = None) -> None:
        with self._connect() as db:
            db.execute(
                "INSERT INTO audits (id, user_id, target, source, ai, ai_server_key, provider, status, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, 'queued', ?)",
                (audit_id, user_id, target, source, int(ai), int(ai_server_key), provider if ai else None,
                 _iso(utcnow())),
            )
            db.execute(  # bounded history per user
                "DELETE FROM audits WHERE user_id = ? AND id NOT IN "
                "(SELECT id FROM audits WHERE user_id = ? ORDER BY created_at DESC LIMIT ?)",
                (user_id, user_id, KEEP_AUDITS_PER_USER),
            )

    def mark_cancelled(self, audit_id: str) -> None:
        with self._connect() as db:
            db.execute("UPDATE audits SET status = 'cancelled', finished_at = ?, error = 'Cancelled.' WHERE id = ?",
                       (_iso(utcnow()), audit_id))

    def previous_audit(self, audit: dict) -> dict | None:
        """The same user's last finished audit of the same target, before this one."""
        with self._connect() as db:
            row = db.execute(
                "SELECT id, created_at, report FROM audits WHERE user_id = ? AND target = ? AND status = 'done' "
                "AND created_at <= ? AND id != ? ORDER BY created_at DESC LIMIT 1",
                (audit["user_id"], audit["target"], audit["created_at"], audit["id"])).fetchone()
        return dict(row) if row else None

    def mark_ai_used(self, audit_id: str) -> None:
        """Charge the AI quota. Called when the agents start, so an audit that fails earlier
        (repository not found, GitHub rate limit, bad upload) costs no AI quota."""
        with self._connect() as db:
            db.execute("UPDATE audits SET ai_used = 1 WHERE id = ?", (audit_id,))

    def mark_running(self, audit_id: str) -> None:
        with self._connect() as db:
            db.execute("UPDATE audits SET status = 'running' WHERE id = ?", (audit_id,))

    def complete_audit(self, audit_id: str, report: AuditReport) -> None:
        card = report.scorecard
        with self._connect() as db:
            db.execute(
                "UPDATE audits SET status = 'done', finished_at = ?, risk_level = ?, security_score = ?, "
                "quality_score = ?, open_findings = ?, report = ? WHERE id = ?",
                (_iso(utcnow()), card.risk_level, card.security_score, card.quality_score,
                 len(report.active_findings), report.model_dump_json(), audit_id),
            )

    def fail_audit(self, audit_id: str, error: str) -> None:
        with self._connect() as db:
            db.execute("UPDATE audits SET status = 'failed', finished_at = ?, error = ? WHERE id = ?",
                       (_iso(utcnow()), error[:500], audit_id))

    def recover_interrupted(self) -> int:
        """Audits cannot survive a restart (jobs live in memory): mark them failed."""
        with self._connect() as db:
            cursor = db.execute(
                "UPDATE audits SET status = 'failed', error = 'Interrupted by a server restart; please retry.', "
                "finished_at = ? WHERE status IN ('queued', 'running')", (_iso(utcnow()),))
            return cursor.rowcount

    def get_audit(self, audit_id: str, with_report: bool = False) -> dict | None:
        columns = AUDIT_COLUMNS + (", report" if with_report else "")
        with self._connect() as db:
            row = db.execute(f"SELECT {columns} FROM audits WHERE id = ?", (audit_id,)).fetchone()  # noqa: S608
        return dict(row) if row else None

    def list_audits(self, user_id: int, limit: int = KEEP_AUDITS_PER_USER) -> list[dict]:
        with self._connect() as db:
            rows = db.execute(f"SELECT {AUDIT_COLUMNS} FROM audits WHERE user_id = ? "  # noqa: S608
                              "ORDER BY created_at DESC LIMIT ?", (user_id, limit)).fetchall()
        return [dict(r) for r in rows]

    def set_public(self, audit_id: str, user_id: int, public: bool) -> bool:
        with self._connect() as db:
            cursor = db.execute("UPDATE audits SET public = ? WHERE id = ? AND user_id = ?",
                                (int(public), audit_id, user_id))
            return cursor.rowcount == 1

    def delete_audit(self, audit_id: str, user_id: int) -> bool:
        with self._connect() as db:
            cursor = db.execute("DELETE FROM audits WHERE id = ? AND user_id = ? AND status IN (?, ?, ?)",
                                (audit_id, user_id, *FINISHED))
            return cursor.rowcount == 1

    def count_server_ai_recent(self, hours: int = 24) -> int:
        """AI audits on the shared key across all users (protects the provider's daily quota).

        Counts audits whose agents started, plus queued or running ones (they may still use it)."""
        with self._connect() as db:
            return int(db.execute(
                "SELECT COUNT(*) FROM audits WHERE ai_server_key = 1 "
                "AND (ai_used = 1 OR status IN ('queued', 'running')) AND created_at >= ?",
                (_iso(utcnow() - timedelta(hours=hours)),)).fetchone()[0])

    def count_recent(self, user_id: int, hours: int = 24, server_ai_only: bool = False) -> int:
        since = _iso(utcnow() - timedelta(hours=hours))
        query = "SELECT COUNT(*) FROM audits WHERE user_id = ? AND created_at >= ?"
        if server_ai_only:  # same rule as count_server_ai_recent: failures before the AI stage are free
            query += " AND ai_server_key = 1 AND (ai_used = 1 OR status IN ('queued', 'running'))"
        with self._connect() as db:
            return int(db.execute(query, (user_id, since)).fetchone()[0])
