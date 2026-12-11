"""End-to-end audit: ingest -> static -> context -> agents -> grounding -> scoring -> summary.

The pipeline degrades gracefully: if the LLM provider is missing, slow or
failing, the deterministic results are still returned (and the failure is
recorded in the report), because a partial audit is far more useful than an
exception.
"""

from __future__ import annotations

import time
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime

from auditor import __version__
from auditor.analyzers import StaticResult, run_static_analysis, sort_key
from auditor.analyzers.secrets import redact
from auditor.context import LLMContext, build_context
from auditor.grounding import apply_triage, ground_claims
from auditor.llm import ProviderConfig, friendly_provider_error
from auditor.models import (
    AuditReport,
    Category,
    ExecutiveSummary,
    Finding,
    LLMRunInfo,
    RemediationStep,
    Repository,
    Scorecard,
    StageTiming,
    Status,
)
from auditor.review import (
    MAX_TRIAGE,
    ProgressFn,
    Reviewer,
    ReviewRequest,
    ReviewResult,
    SummaryRequest,
)
from auditor.scoring import build_scorecard, rule_based_summary
from auditor.suppress import apply_suppressions


def _noop(stage: str, message: str) -> None:
    """Default progress sink."""


class _Timer:
    def __init__(self) -> None:
        self.timings: list[StageTiming] = []

    @contextmanager
    def stage(self, name: str) -> Iterator[None]:
        start = time.perf_counter()
        try:
            yield
        finally:
            self.timings.append(StageTiming(stage=name, seconds=round(time.perf_counter() - start, 3)))


class AuditCancelled(BaseException):
    """Raised from a progress callback to stop an audit. It derives from BaseException so the
    pipeline's "degrade gracefully on any provider error" handlers do not swallow it."""


def describe_error(exc: BaseException, label: str = "The AI provider", model: str = "") -> str:
    """A short, secret-free, actionable description of a provider failure."""
    return redact(friendly_provider_error(exc, label, model or "the selected model"))[0][:400]


def make_reviewer(config: ProviderConfig) -> Reviewer:
    from auditor.crew import CrewReviewer  # lazy: CrewAI takes seconds to import

    return CrewReviewer(config)


def _triage_candidates(static: StaticResult, context: LLMContext) -> list[Finding]:
    """Open security findings whose code the model will actually see."""
    visible = [f for f in static.findings if f.is_active and f.category == Category.SECURITY
               and f.file in context.files and context.files[f.file].shows(f.line, slack=2)]
    return visible[:MAX_TRIAGE]


def _number_llm_findings(findings: list[Finding]) -> list[Finding]:
    for number, finding in enumerate(findings, start=1):
        finding.id = f"L{number:03d}"
    return findings


class _LLMStage:
    """State of the optional agent review, kept together for readability."""

    def __init__(self, reviewer: Reviewer, budget: int) -> None:
        self.reviewer = reviewer
        self.budget = budget
        self.result: ReviewResult | None = None
        self.info: LLMRunInfo | None = None

    def _label(self) -> tuple[str, str]:
        provider, _, model = self.reviewer.label.partition(" · ")
        return provider, model

    @property
    def strengths(self) -> list[str]:
        return self.result.quality.strengths[:5] if self.result else []

    def run(self, repo: Repository, static: StaticResult, timer: _Timer, progress: ProgressFn) -> list[Finding]:
        with timer.stage("context"):
            context = build_context(repo, static, self.budget)
        candidates = _triage_candidates(static, context)
        provider, _, model = self.reviewer.label.partition(" · ")
        self.info = LLMRunInfo(provider=provider, model=model or provider, context_tokens=context.tokens,
                               files_in_context=len(context.files), files_total=len(repo.files),
                               context_files=list(context.files)[:500])
        progress("context", f"Packed {len(context.files)}/{len(repo.files)} files into ~{context.tokens:,} tokens "
                            f"({context.redactions} secrets redacted before sending)")
        progress("agents", f"{len(candidates)} static findings sent for triage; agents are reviewing...")
        try:
            with timer.stage("agents"):
                self.result = self.reviewer.review(
                    ReviewRequest(repo.name, context, candidates, static.metrics), progress)
        except Exception as exc:  # noqa: BLE001 - any provider failure degrades to static results
            self.info.error = describe_error(exc, self.info.provider, self.info.model)
            progress("agents", f"LLM review failed, continuing with static results: {self.info.error}")
            return static.findings

        with timer.stage("grounding"):
            triage = apply_triage(static.findings, self.result.security.triage, {c.id for c in candidates})
            # Security claims first, so a duplicate of a security issue keeps its security label.
            claims = ([(c, Category.SECURITY) for c in self.result.security.findings]
                      + [(c, Category.QUALITY) for c in self.result.quality.findings])
            outcome = ground_claims(claims, context, static.findings)
        self.info = self.info.model_copy(update={
            "claims_total": len(claims), "claims_verified": len(outcome.verified),
            "claims_rejected": len(outcome.rejected), "claims_duplicate": outcome.duplicates,
            "triaged": triage.triaged, "dismissed": triage.dismissed, "disputed": triage.disputed,
        })
        progress("grounding", f"Verified {len(outcome.verified)}/{len(claims)} agent claims against the source "
                              f"({len(outcome.rejected)} rejected, {outcome.duplicates} duplicates); triage dismissed "
                              f"{triage.dismissed} and disputed {triage.disputed} static findings")
        return static.findings + _number_llm_findings(sorted(outcome.verified, key=sort_key) + outcome.rejected)

    def summarize(self, repo: Repository, findings: list[Finding], scorecard: Scorecard, loc: int,
                  timer: _Timer, progress: ProgressFn) -> ExecutiveSummary | None:
        if self.result is None:
            return None
        request = SummaryRequest(repo.name, scorecard, [f for f in findings if f.is_active],
                                 self.result.quality, self.result.security, len(repo.files), loc)
        progress("summary", "Audit lead is writing the executive summary from verified findings only...")
        try:
            with timer.stage("summary"):
                lead = self.reviewer.summarize(request, progress)
        except Exception as exc:  # noqa: BLE001
            progress("summary", f"Summary agent failed ({describe_error(exc, *self._label())}); "
                                "using the rule-based summary")
            return None
        known = {f.id for f in findings}
        return ExecutiveSummary(
            headline=lead.headline, overview=lead.overview, strengths=self.result.quality.strengths[:5],
            remediation_plan=[
                RemediationStep(priority=step.priority, action=step.action,
                                finding_ids=[i for i in step.finding_ids if i in known])  # drop invented ids
                for step in lead.remediation_plan[:6]
            ],
            generated_by="llm",
        )


def _static_stage(repo: Repository, timer: _Timer, progress: ProgressFn) -> StaticResult:
    progress("static", f"Running static analysis on {len(repo.files)} files...")
    with timer.stage("static"):
        static = run_static_analysis(repo)
    progress("static", f"Static analysis found {len(static.findings)} candidate issues")
    return static


class _Suppressions:
    """Applies `auditor: ignore` comments to static findings, then to agent findings."""

    def __init__(self, repo: Repository, enabled: bool) -> None:
        self.sources = {f.path: f.content for f in repo.files} if enabled else {}
        self.count = 0

    def apply(self, findings: list[Finding]) -> None:
        self.count += apply_suppressions(findings, self.sources)  # idempotent: safe to run twice

    def announce(self, progress: ProgressFn) -> None:
        if self.count:
            progress("static", f"{self.count} finding(s) suppressed by `auditor: ignore` comments "
                               "(kept in the report, excluded from scores)")


class _StaticOnly:
    """Null-object stand-in for _LLMStage, so run_audit has no `if llm` branches."""

    result = None
    info = None
    strengths: list[str] = []

    def run(self, repo: Repository, static: StaticResult, timer: _Timer, progress: ProgressFn) -> list[Finding]:
        return static.findings

    def summarize(self, *args: object) -> None:
        return None


def run_audit(repo: Repository, provider: ProviderConfig | None = None, *, reviewer: Reviewer | None = None,
              progress: ProgressFn | None = None, honor_suppressions: bool = True) -> AuditReport:
    """Audit a loaded repository. With neither `provider` nor `reviewer`, runs static-only.

    `honor_suppressions=False` ignores `auditor: ignore` comments (the CLI's --no-suppress)."""
    progress = progress or _noop
    timer = _Timer()
    static = _static_stage(repo, timer, progress)
    suppressions = _Suppressions(repo, honor_suppressions)
    suppressions.apply(static.findings)  # before triage, so suppressed findings are never sent to the agents

    if reviewer is None and provider is not None:
        reviewer = make_reviewer(provider)
    budget = provider.context_budget if provider else 6_000
    stage: _LLMStage | _StaticOnly = _LLMStage(reviewer, budget) if reviewer else _StaticOnly()

    findings = stage.run(repo, static, timer, progress)
    suppressions.apply(findings)  # agent findings on suppressed lines
    suppressions.announce(progress)
    scorecard = build_scorecard(findings, static.metrics)
    summary = stage.summarize(repo, findings, scorecard, static.metrics.total_loc, timer, progress) \
        or rule_based_summary(findings, scorecard, len(repo.files), stage.strengths)
    progress("done", f"Audit complete: risk {scorecard.risk_level}, security {scorecard.security_score}/100")
    return AuditReport(
        tool_version=__version__,
        generated_at=datetime.now(UTC),
        target=repo.name,
        origin=repo.origin,
        mode="hybrid" if stage.result else "static",
        files_scanned=len(repo.files),
        skipped=repo.skipped,
        findings=sorted(findings, key=lambda f: (f.status != Status.OPEN, -f.severity.rank, f.file, f.line)),
        metrics=static.metrics,
        scorecard=scorecard,
        summary=summary,
        llm=stage.info,
        timings=timer.timings,
    )
