"""Background audit jobs with live progress.

Audits take seconds (static) to a few minutes (AI review on a free tier), far
longer than an HTTP request should, so they run on a small worker pool:

* ``POST /api/audits`` validates, records the audit and enqueues it (202);
* the worker appends progress events to the job's in-memory log;
* ``GET /api/audits/{id}/events`` streams that log to the browser with
  Server-Sent Events, so reconnecting clients replay from the start.

Back-pressure: one active audit per user and a bounded global queue; above
that the API answers 409/503 instead of letting work pile up.

Trade-off: job state lives in this process, so the app runs as a single
instance (finished reports are in SQLite and survive restarts). Scaling out
would move the queue to Redis + a worker service; the interface would stay.
"""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Literal

from auditor.github import fetch_github_repo
from auditor.ingest import IngestError, load_zip
from auditor.llm import ProviderConfig
from auditor.models import AuditReport, Repository
from auditor.pipeline import AuditCancelled, run_audit
from web.config import Settings
from web.db import Store

log = logging.getLogger("auditor.jobs")
FINISHED_RETENTION_SECONDS = 15 * 60


class Busy(Exception):
    """The user already has an audit running, or the server queue is full."""

    def __init__(self, message: str, status_code: int) -> None:
        super().__init__(message)
        self.status_code = status_code


@dataclass
class AuditRequest:
    audit_id: str
    user_id: int
    kind: Literal["github", "upload"]
    target: str  # repository URL or uploaded file name
    ai: bool
    provider: str = "groq"
    model: str | None = None  # None: the provider's default model
    server_key: bool = False  # True when the shared server Groq key is used (counts against quota)
    payload: bytes | None = field(default=None, repr=False)
    api_key: str | None = field(default=None, repr=False)  # used for this audit only, never stored
    github_token: str | None = field(default=None, repr=False)


@dataclass
class Job:
    id: str
    user_id: int
    status: str = "queued"  # queued -> running -> done | failed | cancelled
    events: list[dict] = field(default_factory=list)
    started: float = field(default_factory=time.monotonic)
    finished_at: float | None = None
    cancel_requested: threading.Event = field(default_factory=threading.Event, repr=False)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def checkpoint(self, stage: str, message: str) -> None:
        """Progress callback handed to the pipeline; also where cancellation takes effect."""
        if self.cancel_requested.is_set():
            raise AuditCancelled
        self.emit(stage, message)

    def emit(self, stage: str, message: str) -> None:
        with self._lock:
            self.events.append({"type": "progress", "stage": stage, "message": message,
                                "elapsed": round(time.monotonic() - self.started, 1)})

    def finish(self, status: str, message: str | None = None) -> None:
        with self._lock:
            self.status = status
            self.finished_at = time.monotonic()
            self.events.append({"type": "end", "status": status, "message": message,
                                "elapsed": round(time.monotonic() - self.started, 1)})

    def snapshot(self, start: int) -> tuple[list[dict], bool]:
        with self._lock:
            return self.events[start:], self.finished_at is not None


Runner = Callable[[AuditRequest, Callable[[str, str], None]], AuditReport]


def default_runner(settings: Settings) -> Runner:
    def run(request: AuditRequest, progress: Callable[[str, str], None]) -> AuditReport:
        repo = _load(request, settings, progress)
        provider = None
        if request.ai and request.api_key:
            provider = ProviderConfig.create(request.provider, api_key=request.api_key, model=request.model)
            progress("context", f"AI review with {provider.label}")
        elif request.ai:
            progress("static", "No API key available: running static analysis only")
        return run_audit(repo, provider, progress=progress)

    return run


def _load(request: AuditRequest, settings: Settings, progress: Callable[[str, str], None]) -> Repository:
    if request.kind == "github":
        progress("fetch", "Listing the repository and selecting auditable files...")
        repo = fetch_github_repo(request.target, token=request.github_token or settings.github_token)
    else:
        progress("fetch", "Reading the uploaded archive...")
        repo = load_zip(request.payload or b"", request.target.rsplit(".", 1)[0] or "upload")
    skipped = sum(repo.skipped.values())
    progress("fetch", f"Loaded {len(repo.files)} source files from {repo.origin}"
                      + (f" ({skipped} non-source or over-budget files skipped)" if skipped else ""))
    return repo


class JobManager:
    def __init__(self, store: Store, settings: Settings, runner: Runner | None = None) -> None:
        self.store = store
        self.settings = settings
        self.runner = runner or default_runner(settings)
        self.executor = ThreadPoolExecutor(max_workers=settings.max_workers, thread_name_prefix="audit")
        self._jobs: dict[str, Job] = {}
        self._lock = threading.Lock()

    def get(self, audit_id: str) -> Job | None:
        with self._lock:
            return self._jobs.get(audit_id)

    def _prune(self) -> None:
        cutoff = time.monotonic() - FINISHED_RETENTION_SECONDS
        for job_id in [j.id for j in self._jobs.values() if j.finished_at and j.finished_at < cutoff]:
            del self._jobs[job_id]

    def submit(self, request: AuditRequest, source: str) -> Job:
        with self._lock:
            self._prune()
            active = [j for j in self._jobs.values() if j.finished_at is None]
            if any(j.user_id == request.user_id for j in active):
                raise Busy("You already have an audit in progress. Wait for it to finish.", 409)
            if len(active) >= self.settings.max_queue:
                raise Busy("The server is busy right now. Please try again in a few minutes.", 503)
            job = Job(request.audit_id, request.user_id)
            ahead = max(0, len(active) - self.settings.max_workers + 1)
            self._jobs[job.id] = job
        try:
            self.store.create_audit(job.id, request.user_id, request.target, source, request.ai, request.server_key,
                                    request.provider)
        except Exception:
            with self._lock:  # never leave a phantom "active" job that blocks the user with 409s
                self._jobs.pop(job.id, None)
            raise
        job.emit("queue", f"Queued ({ahead} audit{'s' if ahead != 1 else ''} ahead)" if ahead else "Starting...")
        self.executor.submit(self._run, job, request)
        return job

    def cancel(self, audit_id: str, user_id: int) -> bool:
        """Ask a queued or running audit to stop. It stops at its next progress step
        (an in-flight LLM call is not interrupted, so this can take up to a minute)."""
        job = self.get(audit_id)
        if job is None or job.user_id != user_id or job.finished_at is not None:
            return False
        job.cancel_requested.set()
        job.emit("cancel", "Cancelling: the audit will stop at its next step...")
        return True

    def _progress(self, job: Job) -> Callable[[str, str], None]:
        """The job's checkpoint, plus charging the AI quota once the agents actually start."""
        charged = False

        def progress(stage: str, message: str) -> None:
            nonlocal charged
            job.checkpoint(stage, message)  # raises AuditCancelled first if the user cancelled
            if stage == "agents" and not charged:
                charged = True
                self.store.mark_ai_used(job.id)

        return progress

    def _run(self, job: Job, request: AuditRequest) -> None:
        job.status = "running"
        try:
            if job.cancel_requested.is_set():  # cancelled while still queued
                raise AuditCancelled
            self.store.mark_running(job.id)
            report = self.runner(request, self._progress(job))
            self.store.complete_audit(job.id, report)  # inside the try: a DB error must still end the job
            job.finish("done")
        except AuditCancelled:
            self.store.mark_cancelled(job.id)
            job.finish("cancelled", "Audit cancelled.")
        except IngestError as exc:
            self._fail(job, str(exc))
        except Exception:
            log.exception("audit %s failed", job.id)  # never let a worker die silently
            self._fail(job, "The audit failed unexpectedly. Please try again.")
        finally:
            request.payload = None  # free uploaded bytes promptly
            if job.finished_at is None:  # even if recording the failure failed: never leave clients waiting
                job.finish("failed", "The audit failed unexpectedly. Please try again.")

    def _fail(self, job: Job, message: str) -> None:
        try:
            self.store.fail_audit(job.id, message)
        except Exception:
            log.exception("could not record failure of audit %s", job.id)
        job.finish("failed", message)

    def shutdown(self) -> None:
        self.executor.shutdown(wait=False, cancel_futures=True)
