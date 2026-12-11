"""Authentication: email + password, one-click guest accounts, and GitHub OAuth.

* **Passwords** are hashed with scrypt (``web.passwords``). Login failures are
  throttled per email *and* per IP address (5 per 15 minutes by default), and
  every failure gets the same "incorrect email or password" answer, so the
  endpoint does not reveal which emails are registered.
* **Guests** get their own private account per browser (never a shared demo
  account), capped per IP address together with sign-ups.
* **GitHub OAuth** requests no scopes: the app can read the public profile and
  nothing else. The token is still useful: GitHub API calls made with it get
  the user's own 5,000 requests/hour budget. ``state`` (random, kept in a
  short-lived HttpOnly cookie, compared in constant time) prevents login CSRF.

Sessions are server-side; the cookie is HttpOnly, SameSite=Lax and Secure when
the site is served over HTTPS. Every sign-in issues a fresh token (no session
fixation), and changing a password signs out all other sessions.
"""

from __future__ import annotations

import hmac
import json
import secrets
import urllib.parse
import urllib.request
from dataclasses import dataclass

from fastapi import APIRouter, HTTPException, Request, Response
from fastapi.responses import JSONResponse, RedirectResponse
from pydantic import BaseModel, Field

from web.config import Settings
from web.db import Store, User
from web.passwords import hash_password, needs_rehash, normalise_email, password_problem, verify_password

SESSION_COOKIE = "ara_session"
STATE_COOKIE = "ara_oauth_state"
AUTHORIZE_URL = "https://github.com/login/oauth/authorize"
TOKEN_URL = "https://github.com/login/oauth/access_token"  # noqa: S105 - an endpoint, not a secret
USER_URL = "https://api.github.com/user"
FAILURE_WINDOW_MINUTES = 15
DAY_MINUTES = 24 * 60

router = APIRouter()


@dataclass(frozen=True)
class Principal:
    user: User
    github_token: str | None = None
    session_token: str | None = None


def _settings(request: Request) -> Settings:
    return request.app.state.settings


def _store(request: Request) -> Store:
    return request.app.state.store


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def optional_user(request: Request) -> Principal | None:
    token = request.cookies.get(SESSION_COOKIE)
    found = _store(request).session(token) if token else None
    return Principal(found[0], found[1], token) if found else None


def current_user(request: Request) -> Principal:
    principal = optional_user(request)
    if principal is None:
        raise HTTPException(status_code=401, detail="Sign in to continue.")
    return principal


def _start_session(request: Request, response: Response, user: User, github_token: str | None = None) -> Response:
    settings = _settings(request)
    token = _store(request).create_session(user.id, settings.session_days, github_token=github_token)
    response.set_cookie(SESSION_COOKIE, token, max_age=settings.session_days * 86400, httponly=True,
                        samesite="lax", secure=settings.secure_cookies, path="/")
    return response


def _require(enabled: bool, what: str) -> None:
    if not enabled:
        raise HTTPException(status_code=404, detail=f"{what} is not enabled on this server.")


def _check_signup_budget(request: Request) -> str:
    key = f"signup-ip:{client_ip(request)}"
    if _store(request).count_events(key, DAY_MINUTES) >= _settings(request).signups_per_ip_per_day:
        raise HTTPException(status_code=429, detail="Too many new accounts from this network today. "
                                                    "Try again tomorrow or sign in to an existing account.")
    return key


# ---------------------------------------------------------------- email + password


class Credentials(BaseModel):
    email: str = Field(max_length=254)
    password: str = Field(max_length=200)


class Registration(Credentials):
    name: str = Field(default="", max_length=60)


@router.post("/auth/register", status_code=201)
def register(request: Request, body: Registration) -> Response:
    _require(_settings(request).password_login, "Email sign-up")
    email = normalise_email(body.email)
    if email is None:
        raise HTTPException(status_code=400, detail="Enter a valid email address.")
    problem = password_problem(body.password, email)
    if problem:
        raise HTTPException(status_code=400, detail=problem)
    store = _store(request)
    current = optional_user(request)
    name = " ".join(body.name.split()) or email.split("@")[0]
    if current and current.user.provider != "guest":
        raise HTTPException(status_code=400, detail="You are already signed in.")
    if current:  # a guest saving their account: keep the audits they already ran
        user = store.upgrade_guest(current.user.id, email, name, hash_password(body.password))
        if current.session_token:
            store.delete_session(current.session_token)  # privileges changed: issue a fresh token
    else:
        budget_key = _check_signup_budget(request)
        user = store.create_password_user(email, name, hash_password(body.password))
        if user is not None:
            store.record_event(budget_key)
    if user is None:
        raise HTTPException(status_code=409, detail="An account with this email already exists. Sign in instead.")
    return _start_session(request, JSONResponse({"user": user.public()}, status_code=201), user)


@router.post("/auth/login")
def login(request: Request, body: Credentials) -> Response:
    settings, store = _settings(request), _store(request)
    _require(settings.password_login, "Email sign-in")
    email = normalise_email(body.email) or body.email.strip().lower()[:254]
    keys = (f"login-fail-email:{email}", f"login-fail-ip:{client_ip(request)}")
    if any(store.count_events(key, FAILURE_WINDOW_MINUTES) >= settings.login_failures_allowed for key in keys):
        raise HTTPException(status_code=429, detail="Too many failed attempts. Try again in 15 minutes.")
    user, stored = store.password_login(email)
    if not verify_password(body.password, stored) or user is None:  # same work and answer either way
        for key in keys:
            store.record_event(key)
        raise HTTPException(status_code=401, detail="Incorrect email or password.")
    store.clear_events(keys[0])
    if stored and needs_rehash(stored):  # transparently upgrade old cost parameters
        store.set_password(user.id, hash_password(body.password), revoke_sessions=False)
    return _start_session(request, JSONResponse({"user": user.public()}), user)


# ---------------------------------------------------------------- guests


@router.post("/auth/guest", status_code=201)
def guest(request: Request) -> Response:
    _require(_settings(request).guest_login, "Guest access")
    budget_key = _check_signup_budget(request)
    store = _store(request)
    store.prune_guests()
    user = store.create_guest_user()
    store.record_event(budget_key)
    return _start_session(request, JSONResponse({"user": user.public()}, status_code=201), user)


# ---------------------------------------------------------------- GitHub OAuth


def _redirect_uri(request: Request, settings: Settings) -> str:
    base = settings.public_url or str(request.base_url).rstrip("/")
    return f"{base}/auth/github/callback"


def _post_json(url: str, payload: dict) -> dict:
    data = urllib.parse.urlencode(payload).encode()
    request = urllib.request.Request(url, data=data, headers={"Accept": "application/json",  # noqa: S310
                                                              "User-Agent": "agentic-repo-auditor"})
    with urllib.request.urlopen(request, timeout=15) as response:  # noqa: S310 - fixed GitHub URL
        return json.loads(response.read(1_000_000))


def _get_json(url: str, token: str) -> dict:
    request = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json",  # noqa: S310
                                                   "Authorization": f"Bearer {token}",
                                                   "User-Agent": "agentic-repo-auditor"})
    with urllib.request.urlopen(request, timeout=15) as response:  # noqa: S310 - fixed GitHub URL
        return json.loads(response.read(1_000_000))


def exchange_code(settings: Settings, code: str, redirect_uri: str) -> str:
    """Trade the OAuth code for an access token (server-to-server, with the client secret)."""
    reply = _post_json(TOKEN_URL, {"client_id": settings.github_client_id,
                                   "client_secret": settings.github_client_secret,
                                   "code": code, "redirect_uri": redirect_uri})
    token = reply.get("access_token")
    if not token:
        raise ValueError(reply.get("error_description") or "GitHub did not return an access token")
    return token


def fetch_profile(token: str) -> dict:
    return _get_json(USER_URL, token)


@router.get("/auth/github/login")
def github_login(request: Request) -> Response:
    settings = _settings(request)
    _require(settings.github_login_enabled, "GitHub sign-in")
    state = secrets.token_urlsafe(24)
    query = urllib.parse.urlencode({"client_id": settings.github_client_id,
                                    "redirect_uri": _redirect_uri(request, settings),
                                    "state": state, "allow_signup": "true"})
    response = RedirectResponse(f"{AUTHORIZE_URL}?{query}", status_code=302)
    response.set_cookie(STATE_COOKIE, state, max_age=600, httponly=True, samesite="lax",
                        secure=settings.secure_cookies, path="/auth")
    return response


@router.get("/auth/github/callback")
def github_callback(request: Request, code: str = "", state: str = "", error: str = "") -> Response:
    settings = _settings(request)
    expected = request.cookies.get(STATE_COOKIE, "")
    if error:
        return RedirectResponse("/login?error=denied", status_code=303)
    if not (code and expected and hmac.compare_digest(state, expected)):
        return RedirectResponse("/login?error=state", status_code=303)
    try:
        token = exchange_code(settings, code, _redirect_uri(request, settings))
        profile = fetch_profile(token)
    except (OSError, ValueError):
        return RedirectResponse("/login?error=github", status_code=303)
    user = _store(request).upsert_user("github", str(profile["id"]), profile["login"], profile.get("name"),
                                       profile.get("avatar_url"))
    response = _start_session(request, RedirectResponse("/app", status_code=303), user, github_token=token)
    response.delete_cookie(STATE_COOKIE, path="/auth")
    return response


# ---------------------------------------------------------------- session & account


@router.post("/auth/logout")
def logout(request: Request) -> Response:
    token = request.cookies.get(SESSION_COOKIE)
    if token:
        _store(request).delete_session(token)
    response = Response(status_code=204)
    response.delete_cookie(SESSION_COOKIE, path="/")
    return response


class PasswordChange(BaseModel):
    current_password: str = Field(max_length=200)
    new_password: str = Field(max_length=200)


@router.post("/api/account/password", status_code=204)
def change_password(request: Request, body: PasswordChange) -> Response:
    principal = current_user(request)
    store = _store(request)
    if principal.user.provider != "password":
        raise HTTPException(status_code=400, detail="This account signs in without a password.")
    key = f"login-fail-email:{principal.user.email}"
    if store.count_events(key, FAILURE_WINDOW_MINUTES) >= _settings(request).login_failures_allowed:
        raise HTTPException(status_code=429, detail="Too many failed attempts. Try again in 15 minutes.")
    if not verify_password(body.current_password, store.password_hash(principal.user.id)):
        store.record_event(key)
        raise HTTPException(status_code=400, detail="Your current password is incorrect.")
    problem = password_problem(body.new_password, principal.user.email or "")
    if problem:
        raise HTTPException(status_code=400, detail=problem)
    store.set_password(principal.user.id, hash_password(body.new_password), keep_session=principal.session_token)
    return Response(status_code=204)


@router.delete("/api/account", status_code=204)
def delete_account(request: Request) -> Response:
    principal = current_user(request)
    _store(request).delete_user(principal.user.id)  # sessions, credentials and audits cascade
    response = Response(status_code=204)
    response.delete_cookie(SESSION_COOKIE, path="/")
    return response
