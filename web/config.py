"""Settings, read once from the environment at startup."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit


def _flag(name: str, default: bool = False) -> bool:
    value = os.getenv(name, "").strip().lower()
    return default if not value else value in {"1", "true", "yes", "on"}


def _int(name: str, default: int) -> int:
    value = os.getenv(name, "").strip()
    return int(value) if value.isdigit() else default


@dataclass(frozen=True)
class Settings:
    public_url: str | None = None  # e.g. https://auditor.example.com (used for OAuth redirects)
    github_client_id: str | None = None
    github_client_secret: str | None = field(default=None, repr=False)
    password_login: bool = True  # email + password accounts
    guest_login: bool = True  # one-click private guest accounts (per browser, not shared)
    db_path: Path = Path("data/auditor.db")
    groq_api_key: str | None = field(default=None, repr=False)  # server key for AI audits
    github_token: str | None = field(default=None, repr=False)  # fallback GitHub API token
    daily_audits: int = 20
    daily_ai_audits: int = 5  # per user, when the server's Groq key is used
    global_daily_ai_audits: int = 150  # across all users: protects the provider's daily request quota
    signups_per_ip_per_day: int = 10  # accounts and guest sessions created from one IP address
    login_failures_allowed: int = 5  # per email and per IP within 15 minutes
    max_workers: int = 2
    max_queue: int = 20
    max_upload_mb: int = 20
    session_days: int = 7

    @property
    def github_login_enabled(self) -> bool:
        return bool(self.github_client_id and self.github_client_secret)

    @property
    def secure_cookies(self) -> bool:
        return bool(self.public_url and self.public_url.startswith("https://"))

    @property
    def public_host(self) -> str | None:
        return urlsplit(self.public_url).netloc if self.public_url else None

    @classmethod
    def from_env(cls) -> Settings:
        return cls(
            public_url=(os.getenv("PUBLIC_URL") or "").rstrip("/") or None,
            github_client_id=os.getenv("GITHUB_CLIENT_ID") or None,
            github_client_secret=os.getenv("GITHUB_CLIENT_SECRET") or None,
            password_login=_flag("AUDITOR_PASSWORD_LOGIN", default=True),
            guest_login=_flag("AUDITOR_GUEST_LOGIN", default=True),
            db_path=Path(os.getenv("AUDITOR_DB_PATH", "data/auditor.db")),
            groq_api_key=os.getenv("GROQ_API_KEY") or None,
            github_token=os.getenv("GITHUB_TOKEN") or None,
            daily_audits=_int("AUDITOR_DAILY_AUDITS", 20),
            daily_ai_audits=_int("AUDITOR_DAILY_AI_AUDITS", 5),
            global_daily_ai_audits=_int("AUDITOR_GLOBAL_DAILY_AI_AUDITS", 150),
            signups_per_ip_per_day=_int("AUDITOR_SIGNUPS_PER_IP_PER_DAY", 10),
            max_workers=_int("AUDITOR_MAX_WORKERS", 2),
            max_queue=_int("AUDITOR_MAX_QUEUE", 20),
            max_upload_mb=_int("AUDITOR_MAX_UPLOAD_MB", 20),
            session_days=_int("AUDITOR_SESSION_DAYS", 7),
        )
