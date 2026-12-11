"""Application factory.

    uvicorn web.main:create_app --factory --port 8000

A factory (instead of a module-level ``app``) keeps imports side-effect free,
so tests can build isolated apps with their own database and fake runner.
"""

from __future__ import annotations

import logging
import threading
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from pathlib import Path

from dotenv import load_dotenv
from fastapi import FastAPI, Request
from fastapi.exception_handlers import http_exception_handler
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException

from auditor import __version__
from web import api, auth
from web.config import Settings
from web.db import Store
from web.jobs import JobManager, Runner
from web.security import SecurityMiddleware

STATIC = Path(__file__).parent / "static"
PAGE_HEADERS = {"Cache-Control": "no-cache"}
PAGES = {"/": "index.html", "/login": "login.html", "/app": "app.html", "/r/{report_id}": "report.html"}
log = logging.getLogger("auditor")


class RevalidatedStaticFiles(StaticFiles):
    """Assets are not fingerprinted (no build step), so browsers must revalidate
    them (a cheap ETag check) to pick up new deploys instead of stale caches."""

    async def get_response(self, path: str, scope):
        response = await super().get_response(path, scope)
        response.headers["Cache-Control"] = "no-cache"
        return response


def _warm_crewai() -> None:
    try:
        import auditor.crew  # noqa: F401
    except Exception:
        log.exception("CrewAI warm-up failed")


def _lifespan(jobs: JobManager, warm_up: bool, interrupted: int) -> Callable:
    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        if interrupted:
            log.warning("Marked %d interrupted audits as failed", interrupted)
        if warm_up:
            # CrewAI takes ~8-15s to import; do it off the request path so the first
            # AI audit does not pay for it (measured in a live run).
            threading.Thread(target=_warm_crewai, name="warm-crewai", daemon=True).start()
        yield
        jobs.shutdown()

    return lifespan


def _render(settings: Settings, name: str, request: Request, status_code: int = 200) -> HTMLResponse:
    # Open Graph tags need absolute URLs for link previews (LinkedIn, X, Slack).
    base = settings.public_url or str(request.base_url).rstrip("/")
    html = (STATIC / name).read_text(encoding="utf-8").replace("%BASE_URL%", base)
    return HTMLResponse(html, status_code=status_code, headers=PAGE_HEADERS)


def _add_pages(app: FastAPI, settings: Settings) -> None:
    def page(name: str) -> Callable:
        async def serve(request: Request) -> HTMLResponse:
            return _render(settings, name, request)
        return serve

    for path, name in PAGES.items():
        app.add_api_route(path, page(name), include_in_schema=False)

    @app.get("/favicon.svg", include_in_schema=False)
    def favicon() -> FileResponse:
        return FileResponse(STATIC / "favicon.svg", headers={"Cache-Control": "public, max-age=86400"})

    @app.get("/healthz", include_in_schema=False)
    def health() -> JSONResponse:
        return JSONResponse({"status": "ok", "version": __version__})

    @app.exception_handler(StarletteHTTPException)
    async def not_found_page(request: Request, exc: StarletteHTTPException) -> Response:
        """Browsers get a styled 404 page; the API keeps returning JSON errors."""
        is_page = not request.url.path.startswith(("/api/", "/auth/", "/static/"))
        if exc.status_code == 404 and is_page and "text/html" in request.headers.get("accept", ""):
            return _render(settings, "404.html", request, status_code=404)
        return await http_exception_handler(request, exc)

    app.mount("/static", RevalidatedStaticFiles(directory=STATIC), name="static")


def create_app(settings: Settings | None = None, runner: Runner | None = None) -> FastAPI:
    if settings is None:
        load_dotenv()  # local development convenience; real environment variables win
        settings = Settings.from_env()
    store = Store(settings.db_path)
    interrupted = store.recover_interrupted()
    store.prune_guests()
    jobs = JobManager(store, settings, runner)

    app = FastAPI(title="AgenticRepo-Auditor API", version=__version__,
                  lifespan=_lifespan(jobs, bool(settings.groq_api_key and runner is None), interrupted),
                  docs_url="/api/docs", redoc_url=None, openapi_url="/api/openapi.json",
                  description="Hybrid static analysis + multi-agent LLM code auditing with grounded findings.")
    app.state.settings, app.state.store, app.state.jobs = settings, store, jobs
    app.add_middleware(SecurityMiddleware, settings=settings)
    app.include_router(auth.router)
    app.include_router(api.router)
    _add_pages(app, settings)
    return app
