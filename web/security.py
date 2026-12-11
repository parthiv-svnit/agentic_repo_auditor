"""HTTP hardening, written as plain ASGI middleware so streaming (SSE) responses
pass through untouched.

* **CSRF:** state-changing requests (POST/PATCH/PUT/DELETE) must come from this
  site, judged by the browser-set ``Origin`` header or ``Sec-Fetch-Site``.
  Together with ``SameSite=Lax`` session cookies, another site cannot make a
  signed-in user's browser start or delete audits. Requests carrying neither
  header come from non-browser clients, which cannot ride a victim's cookies.
* **Content-Security-Policy:** scripts and styles only from this origin, so
  injected markup cannot execute. The front end never uses inline scripts or
  inline style attributes, which is what makes this strict policy possible.
* Clickjacking, MIME-sniffing and referrer leaks are blocked with the usual headers.
"""

from __future__ import annotations

from urllib.parse import urlsplit

from starlette.types import ASGIApp, Message, Receive, Scope, Send

from web.config import Settings

UNSAFE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})

APP_CSP = "; ".join([
    "default-src 'self'",
    "script-src 'self'",
    "style-src 'self'",
    "img-src 'self' data: https://avatars.githubusercontent.com",
    "connect-src 'self'",
    "font-src 'self'",
    "object-src 'none'",
    "base-uri 'none'",
    "frame-ancestors 'none'",
    "form-action 'self' https://github.com",
])
# FastAPI's interactive API docs load Swagger UI from a CDN and use inline scripts.
DOCS_CSP = "; ".join([
    "default-src 'self'",
    "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net",
    "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net",
    "img-src 'self' data: https://fastapi.tiangolo.com",
    "connect-src 'self'",
    "frame-ancestors 'none'",
])


class SecurityMiddleware:
    def __init__(self, app: ASGIApp, settings: Settings) -> None:
        self.app = app
        self.settings = settings

    def _same_origin(self, headers: dict[str, str]) -> bool:
        origin = headers.get("origin")
        if origin:
            allowed = {headers.get("host"), headers.get("x-forwarded-host"), self.settings.public_host}
            return urlsplit(origin).netloc in allowed - {None}
        fetch_site = headers.get("sec-fetch-site")
        return fetch_site is None or fetch_site in {"same-origin", "none"}

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        headers = {k.decode("latin-1"): v.decode("latin-1") for k, v in scope["headers"]}
        if scope["method"] in UNSAFE_METHODS and not self._same_origin(headers):
            await send({"type": "http.response.start", "status": 403,
                        "headers": [(b"content-type", b"application/json")]})
            await send({"type": "http.response.body", "body": b'{"detail":"Cross-site request blocked."}'})
            return
        csp = DOCS_CSP if scope["path"].startswith("/api/docs") else APP_CSP
        extra = [
            (b"content-security-policy", csp.encode()),
            (b"x-content-type-options", b"nosniff"),
            (b"x-frame-options", b"DENY"),
            (b"referrer-policy", b"strict-origin-when-cross-origin"),
            (b"permissions-policy", b"camera=(), microphone=(), geolocation=(), interest-cohort=()"),
            (b"cross-origin-opener-policy", b"same-origin"),
        ]
        if self.settings.secure_cookies:
            extra.append((b"strict-transport-security", b"max-age=31536000; includeSubDomains"))

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                message["headers"] = list(message.get("headers", [])) + extra
            await send(message)

        await self.app(scope, receive, send_with_headers)
