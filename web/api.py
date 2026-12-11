"""JSON API used by the dashboard (documented at /api/docs).

Access rules: audits belong to the user who started them. A report can be
made public by its owner; public reports are readable by anyone with the
link (IDs are 128-bit random, so they cannot be guessed or enumerated).
Someone else's private audit answers 404, not 403, to avoid confirming that
it exists.
"""

from __future__ import annotations

import asyncio
import json
import secrets
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Annotated, Literal
from urllib.parse import unquote

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, Response
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field

from auditor.compare import compare_reports
from auditor.github import parse_github_url
from auditor.ingest import IngestError
from auditor.llm import PROVIDERS, ProviderConfig, validate_api_key, validate_model, verify_credentials
from auditor.models import AuditReport
from auditor.report import render_json, render_markdown
from auditor.sarif import to_sarif
from web.auth import Principal, current_user, optional_user
from web.badge import security_badge
from web.config import Settings
from web.db import Store
from web.jobs import AuditRequest, Busy, JobManager

router = APIRouter(prefix="/api")
SAMPLE_ID = "sample"
SAMPLE_PATH = Path(__file__).parent / "data" / "sample_report.json"
SSE_POLL_SECONDS = 0.4
SSE_KEEPALIVE_SECONDS = 15


def _settings(request: Request) -> Settings:
    return request.app.state.settings


def _store(request: Request) -> Store:
    return request.app.state.store


def _jobs(request: Request) -> JobManager:
    return request.app.state.jobs


User = Annotated[Principal, Depends(current_user)]
MaybeUser = Annotated[Principal | None, Depends(optional_user)]


def _quota(request: Request, principal: Principal) -> dict:
    settings, store = _settings(request), _store(request)
    used = store.count_recent(principal.user.id)
    used_ai = store.count_recent(principal.user.id, server_ai_only=True)
    shared_exhausted = store.count_server_ai_recent() >= settings.global_daily_ai_audits
    return {"audits_left": max(0, settings.daily_audits - used), "audits_per_day": settings.daily_audits,
            "ai_audits_left": max(0, settings.daily_ai_audits - used_ai)
            if settings.groq_api_key and not shared_exhausted else 0,
            "ai_audits_per_day": settings.daily_ai_audits, "shared_ai_exhausted": shared_exhausted}


@router.get("/me")
def me(request: Request, principal: MaybeUser) -> dict:
    settings = _settings(request)
    return {
        "user": principal.user.public() if principal else None,
        "quota": _quota(request, principal) if principal else None,
        "features": {"github_login": settings.github_login_enabled, "password_login": settings.password_login,
                     "guest_login": settings.guest_login, "server_ai": bool(settings.groq_api_key),
                     "max_upload_mb": settings.max_upload_mb},
    }


@router.get("/providers")
def providers(request: Request) -> dict:
    """The AI providers a user can choose on this site, with where to get a key."""
    settings = _settings(request)
    return {"providers": [
        {"key": spec.key, "label": spec.label, "note": spec.note, "key_url": spec.key_url,
         "default_model": spec.default_model, "suggested_models": list(spec.suggested_models),
         "model_prefix": spec.model_prefix, "shared_key": spec.key == "groq" and bool(settings.groq_api_key)}
        for spec in PROVIDERS.values() if spec.web
    ]}


class AiChoice(BaseModel):
    provider: str = Field(default="groq", max_length=20)
    api_key: str | None = Field(default=None, max_length=300)  # used for this audit only, never stored
    model: str | None = Field(default=None, max_length=120)


class AuditCreate(AiChoice):
    github_url: str = Field(max_length=300)
    ai: bool = True


@dataclass(frozen=True)
class ResolvedAi:
    api_key: str | None
    model: str | None
    server_key: bool


def _validated(choice: AiChoice) -> tuple[str | None, str | None]:
    """(api key, model) after checking the provider, key format and model; 400 on bad input."""
    spec = PROVIDERS.get(choice.provider)
    if spec is None or not spec.web:
        raise HTTPException(status_code=400, detail="Choose one of the supported AI providers.")
    try:
        model = validate_model(choice.provider, choice.model) if (choice.model or "").strip() else None
        key = validate_api_key(choice.api_key) if (choice.api_key or "").strip() else None
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return key, model


def _resolve_ai(request: Request, principal: Principal, ai: bool, choice: AiChoice) -> ResolvedAi:
    """Choose the key for this audit and enforce quotas."""
    settings, store = _settings(request), _store(request)
    if store.count_recent(principal.user.id) >= settings.daily_audits:
        raise HTTPException(status_code=429, detail="Daily audit limit reached. Please come back tomorrow.")
    key, model = _validated(choice)
    if not ai or key:
        return ResolvedAi(key if ai else None, model, server_key=False)
    if choice.provider != "groq":
        label = PROVIDERS[choice.provider].label
        raise HTTPException(status_code=400, detail=f"Add your {label} API key, or switch to Groq to use the "
                                                    "shared free key.")
    if not settings.groq_api_key:
        return ResolvedAi(None, model, server_key=False)  # runs static-only; the progress log explains why
    if store.count_server_ai_recent() >= settings.global_daily_ai_audits:
        raise HTTPException(status_code=429, detail="Today's shared AI budget is used up. Add your own API key "
                                                    "or run a static-only audit.")
    if store.count_recent(principal.user.id, server_ai_only=True) >= settings.daily_ai_audits:
        raise HTTPException(status_code=429, detail="Daily AI-review limit reached on the shared key. Add your own "
                                                    "API key or run a static-only audit.")
    return ResolvedAi(settings.groq_api_key, model, server_key=True)


def _submit(request: Request, audit: AuditRequest, source: str) -> dict:
    try:
        job = _jobs(request).submit(audit, source)
    except Busy as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
    return {"id": job.id, "status": job.status}


@router.post("/audits", status_code=202)
def create_audit(request: Request, body: AuditCreate, principal: User) -> dict:
    try:
        ref = parse_github_url(body.github_url)
    except IngestError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    ai = _resolve_ai(request, principal, body.ai, body)
    audit = AuditRequest(audit_id=secrets.token_urlsafe(16), user_id=principal.user.id, kind="github",
                         target=f"https://github.com/{ref.owner}/{ref.repo}" + (f"/tree/{ref.ref}" if ref.ref else ""),
                         ai=body.ai, provider=body.provider, model=ai.model, server_key=ai.server_key,
                         api_key=ai.api_key, github_token=principal.github_token)
    return _submit(request, audit, source="github")


KEY_TESTS_PER_HOUR = 10


@router.post("/providers/test")
def test_provider_key(request: Request, body: AiChoice, principal: User) -> dict:
    """Check a key with the smallest possible request. Rate-limited, so the site cannot be
    used as an oracle for checking stolen keys in bulk."""
    key, model = _validated(body)
    if key is None:
        raise HTTPException(status_code=400, detail="Paste an API key to test.")
    store, throttle = _store(request), f"keytest:{principal.user.id}"
    if store.count_events(throttle, 60) >= KEY_TESTS_PER_HOUR:
        raise HTTPException(status_code=429, detail="Too many key tests this hour. Try again later.")
    store.record_event(throttle)
    config = ProviderConfig.create(body.provider, api_key=key, model=model)
    try:
        status = verify_credentials(config)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"status": status, "provider": config.spec.label, "model": config.model}


async def _read_limited(request: Request, limit: int) -> bytes:
    declared = request.headers.get("content-length", "")
    if declared.isdigit() and int(declared) > limit:
        raise HTTPException(status_code=413, detail=f"Uploads are limited to {limit // 1_000_000} MB.")
    chunks, size = [], 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > limit:  # do not trust Content-Length alone
            raise HTTPException(status_code=413, detail=f"Uploads are limited to {limit // 1_000_000} MB.")
        chunks.append(chunk)
    return b"".join(chunks)


@router.post("/audits/upload", status_code=202)
async def upload_audit(request: Request, principal: User, ai: bool = True,
                       x_filename: Annotated[str, Header(max_length=200)] = "upload.zip",
                       x_provider: Annotated[str, Header(max_length=20)] = "groq",
                       x_api_key: Annotated[str | None, Header(max_length=300)] = None,
                       x_model: Annotated[str | None, Header(max_length=120)] = None) -> dict:
    data = await _read_limited(request, _settings(request).max_upload_mb * 1_000_000)
    if not data.startswith(b"PK\x03\x04"):
        raise HTTPException(status_code=400, detail="Upload a .zip archive of your project.")
    choice = AiChoice(provider=x_provider, api_key=x_api_key, model=x_model)
    resolved = await asyncio.to_thread(_resolve_ai, request, principal, ai, choice)
    name = Path(unquote(x_filename).replace("\\", "/")).name[:120] or "upload.zip"  # sent URL-encoded
    audit = AuditRequest(audit_id=secrets.token_urlsafe(16), user_id=principal.user.id, kind="upload",
                         target=name, ai=ai, provider=x_provider, model=resolved.model,
                         server_key=resolved.server_key, api_key=resolved.api_key, payload=data)
    return await asyncio.to_thread(_submit, request, audit, "upload")


@router.get("/audits")
def list_audits(request: Request, principal: User) -> dict:
    return {"audits": _store(request).list_audits(principal.user.id), "quota": _quota(request, principal)}


def _owned(request: Request, audit_id: str, principal: Principal, with_report: bool = False) -> dict:
    audit = _store(request).get_audit(audit_id, with_report=with_report)
    if audit is None or audit["user_id"] != principal.user.id:
        raise HTTPException(status_code=404, detail="Audit not found.")
    return audit


def _shape(audit: dict) -> dict:
    report = audit.pop("report", None)
    audit.pop("user_id", None)
    audit["public"] = bool(audit["public"])
    audit["ai"] = bool(audit["ai"])
    if report:
        audit["report"] = json.loads(report)
    return audit


def _comparison(request: Request, audit: dict) -> dict | None:
    """Changes since the user's previous audit of the same repository (deterministic findings)."""
    if audit["status"] != "done" or not audit.get("report"):
        return None
    previous = _store(request).previous_audit(audit)
    if previous is None or not previous["report"]:
        return None
    result = compare_reports(AuditReport.model_validate_json(audit["report"]),
                             AuditReport.model_validate_json(previous["report"]))
    return {**result, "previous_id": previous["id"], "previous_at": previous["created_at"]}


@router.get("/audits/{audit_id}")
def get_audit(request: Request, audit_id: str, principal: User) -> dict:
    audit = _owned(request, audit_id, principal, with_report=True)
    comparison = _comparison(request, audit)
    return {**_shape(audit), "comparison": comparison}


@router.post("/audits/{audit_id}/cancel", status_code=202)
def cancel_audit(request: Request, audit_id: str, principal: User) -> dict:
    _owned(request, audit_id, principal)
    if not _jobs(request).cancel(audit_id, principal.user.id):
        raise HTTPException(status_code=409, detail="This audit has already finished.")
    return {"id": audit_id, "status": "cancelling"}


class AuditUpdate(BaseModel):
    public: bool


@router.patch("/audits/{audit_id}")
def update_audit(request: Request, audit_id: str, body: AuditUpdate, principal: User) -> dict:
    audit = _owned(request, audit_id, principal)
    if audit["status"] != "done":
        raise HTTPException(status_code=409, detail="Only finished audits can be shared.")
    _store(request).set_public(audit_id, principal.user.id, body.public)
    return {"id": audit_id, "public": body.public}


@router.delete("/audits/{audit_id}", status_code=204)
def delete_audit(request: Request, audit_id: str, principal: User) -> Response:
    _owned(request, audit_id, principal)
    if not _store(request).delete_audit(audit_id, principal.user.id):
        raise HTTPException(status_code=409, detail="An audit cannot be deleted while it is running.")
    return Response(status_code=204)


def _sse(event: dict) -> str:
    return f"data: {json.dumps(event)}\n\n"


@router.get("/audits/{audit_id}/events")
async def audit_events(request: Request, audit_id: str, principal: User) -> StreamingResponse:
    audit = await asyncio.to_thread(_owned, request, audit_id, principal)
    job = _jobs(request).get(audit_id)

    async def stream():
        if job is None:  # finished before this server process started, or long ago
            yield _sse({"type": "end", "status": audit["status"], "message": audit.get("error")})
            return
        sent, idle = 0, 0.0
        while not await request.is_disconnected():
            events, finished = job.snapshot(sent)
            for event in events:
                yield _sse(event)
            sent += len(events)
            if finished and not events:
                return
            idle = 0.0 if events else idle + SSE_POLL_SECONDS
            if idle >= SSE_KEEPALIVE_SECONDS:  # keeps proxies from closing an idle stream
                yield ": keep-alive\n\n"
                idle = 0.0
            await asyncio.sleep(SSE_POLL_SECONDS)

    return StreamingResponse(stream(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@lru_cache(maxsize=1)
def _load_sample() -> AuditReport:  # read once: the landing page requests it on every visit
    return AuditReport.model_validate_json(SAMPLE_PATH.read_text(encoding="utf-8"))


def _readable_report(request: Request, report_id: str, principal: Principal | None) -> tuple[dict, AuditReport]:
    if report_id == SAMPLE_ID:
        report = _load_sample()
        return {"id": SAMPLE_ID, "target": report.target, "public": True, "owner": False, "sample": True}, report
    audit = _store(request).get_audit(report_id, with_report=True)
    is_owner = bool(audit and principal and audit["user_id"] == principal.user.id)
    if audit is None or audit["status"] != "done" or not (audit["public"] or is_owner):
        raise HTTPException(status_code=404, detail="Report not found or not shared.")
    meta = {"id": report_id, "target": audit["target"], "public": bool(audit["public"]), "owner": is_owner,
            "sample": False}
    return meta, AuditReport.model_validate_json(audit["report"])


@router.get("/reports/{report_id}")
def get_report(request: Request, report_id: str, principal: MaybeUser) -> dict:
    meta, report = _readable_report(request, report_id, principal)
    return {**meta, "report": json.loads(render_json(report))}


@router.get("/reports/{report_id}/badge.svg")
def report_badge(request: Request, report_id: str) -> Response:
    """README badge. Anonymous on purpose (GitHub's image proxy fetches it), so only
    public reports and the sample have one."""
    _, report = _readable_report(request, report_id, None)
    card = report.scorecard
    return Response(security_badge(card.security_score, card.security_grade), media_type="image/svg+xml",
                    headers={"Cache-Control": "public, max-age=300"})


@router.get("/reports/{report_id}/export")
def export_report(request: Request, report_id: str, principal: MaybeUser,
                  format: Literal["md", "json", "sarif"] = Query("md")) -> Response:
    _, report = _readable_report(request, report_id, principal)
    stem = f"audit-{''.join(c if c.isalnum() or c in '-_' else '-' for c in report.target)[:60]}"
    if format == "md":
        body, media, ext = render_markdown(report), "text/markdown; charset=utf-8", "md"
    elif format == "json":
        body, media, ext = render_json(report), "application/json", "json"
    else:
        body, media, ext = json.dumps(to_sarif(report), indent=2), "application/sarif+json", "sarif"
    return Response(body, media_type=media, headers={"Content-Disposition": f'attachment; filename="{stem}.{ext}"'})
