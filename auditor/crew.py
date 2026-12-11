"""CrewAI implementation of the :class:`~auditor.review.Reviewer` protocol.

This is the only module that imports CrewAI (a slow, heavy import), and the
pipeline imports it lazily, only when an LLM provider is configured.

Agents and why they are separate:

* **Principal Software Architect** reads code + AST metrics -> design and
  maintainability findings.
* **Application Security Lead** reads code + static candidates -> triage
  verdicts for the candidates, plus security issues rules cannot see.
* **Audit Lead** reads *only verified results* (no code) -> executive summary
  and remediation plan. It runs in a second kickoff, after grounding, so
  hallucinated claims can never leak into the summary.

The first two tasks have ``context=[]``: they are independent, so the
security task does not pay tokens to re-read the architect's output.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import Any, TypeVar

from pydantic import BaseModel

from auditor.llm import ProviderConfig, model_options, quiet_crewai

quiet_crewai()  # must run before CrewAI is imported

from crewai import LLM, Agent, Crew, Process, Task  # noqa: E402
from crewai.tasks.task_output import TaskOutput  # noqa: E402

from auditor.context import estimate_tokens  # noqa: E402
from auditor.ratelimit import (  # noqa: E402
    TokenRateLimiter,
    is_rate_limit_error,
    retry_delay_seconds,
    shared_limiter,
)
from auditor.review import (  # noqa: E402
    LeadSummary,
    ProgressFn,
    QualityReview,
    ReviewRequest,
    ReviewResult,
    SecurityReview,
    SummaryRequest,
    parse_json_model,
    quality_prompt,
    security_prompt,
    summary_prompt,
)

M = TypeVar("M", bound=BaseModel)
MAX_RETRIES = 3


class PacedLLM(LLM):
    """``crewai.LLM`` plus client-side TPM pacing and retries (rate limits, transient errors).

    Always served by LiteLLM. ``LLM(...)`` in CrewAI 1.x is a factory: for some model prefixes
    (``openai/``, ``anthropic/``, ``gemini/``, OpenAI-compatible URLs) it returns one of its own
    native SDK clients instead, which is another class, so pacing and retries would be silently
    skipped, and Gemini and Anthropic would need SDKs this project does not install. Reporting
    no native provider keeps every model in ``auditor.llm.PROVIDERS`` on LiteLLM, which routes
    by prefix (see the SSRF notes in docs/DESIGN.md). ``test_crew.py`` checks each provider.
    """

    @classmethod
    def _get_native_provider(cls, provider: str) -> None:
        return None

    def __init__(self, *, limiter: TokenRateLimiter | None, notify: Callable[[str], None],
                 reserve_output_tokens: int, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._limiter = limiter
        self._notify = notify
        self._reserve = reserve_output_tokens

    def call(self, messages: Any, *args: Any, **kwargs: Any) -> Any:
        text = messages if isinstance(messages, str) else " ".join(str(m.get("content", "")) for m in messages)
        tokens = estimate_tokens(text) + self._reserve
        for attempt in range(MAX_RETRIES + 1):
            if self._limiter is not None:
                self._limiter.acquire(tokens, on_wait=lambda s: self._notify(
                    f"Pacing for the provider's tokens-per-minute limit: waiting {s:.0f}s"))
            try:
                return super().call(messages, *args, **kwargs)
            except Exception as exc:
                delay = retry_delay_seconds(exc, attempt)
                if delay is None or attempt == MAX_RETRIES:
                    raise
                reason = "rate limit hit" if is_rate_limit_error(exc) else "transient provider error"
                self._notify(f"Provider {reason}; retrying in {delay:.0f}s")
                time.sleep(delay)
        raise RuntimeError("unreachable")  # pragma: no cover


def schema_guardrail(model: type[BaseModel]) -> Callable[[TaskOutput], Any]:
    """CrewAI guardrail: the answer must validate against our Pydantic schema.

    On failure CrewAI re-prompts the agent with the validation error so it can
    correct itself (bounded by ``guardrail_max_retries``). This replaces
    ``output_pydantic``, whose fallback converter spends extra hidden LLM calls
    and, in CrewAI 0.193, crashed on ``X | None`` fields. It must be a plain
    function: CrewAI inspects its source and signature.
    """

    # No return annotation: CrewAI checks it at runtime and rejects string annotations.
    def guardrail(output: TaskOutput):
        try:
            parsed = parse_json_model(output.raw or "", model)
        except ValueError as exc:
            return False, f"Answer with one JSON object matching the requested format. Problem: {exc}"
        return True, parsed.model_dump_json()

    guardrail.__name__ = f"validate_{model.__name__}"
    return guardrail


def _extract_model(output: TaskOutput | None, model: type[M]) -> M:
    if output is None:
        raise ValueError("The agent produced no output.")
    return parse_json_model(output.raw or "", model)


def _json_task(description: str, agent: Agent, model: type[BaseModel]) -> Task:
    return Task(
        description=description,
        agent=agent,
        expected_output=f"A single JSON object for {model.__name__}, exactly in the format described above.",
        guardrail=schema_guardrail(model),
        guardrail_max_retries=1,  # one self-correction attempt; TPM budgets are tight
        context=[],  # tasks are independent: do not pay tokens to re-read earlier outputs
    )


class CrewReviewer:
    def __init__(self, config: ProviderConfig, verbose: bool = False) -> None:
        self.config = config
        self.verbose = verbose
        self.label = config.label

    def _llm(self, progress: ProgressFn) -> PacedLLM:
        limiter = (shared_limiter(self.config.provider, self.config.api_key, self.config.tpm_limit)
                   if self.config.tpm_limit else None)
        return PacedLLM(
            model=self.config.model,
            api_key=self.config.api_key,
            base_url=self.config.base_url,
            temperature=self.config.temperature,
            max_tokens=self.config.max_output_tokens,
            timeout=180,
            limiter=limiter,
            reserve_output_tokens=self.config.max_output_tokens // 2,
            notify=lambda message: progress("agents", message),
            **model_options(self.config.model),
        )

    def _agent(self, role: str, goal: str, backstory: str, llm: PacedLLM) -> Agent:
        return Agent(role=role, goal=goal, backstory=backstory, llm=llm, allow_delegation=False,
                     verbose=self.verbose, max_iter=3, max_retry_limit=1)

    def review(self, request: ReviewRequest, progress: ProgressFn) -> ReviewResult:
        llm = self._llm(progress)
        architect = self._agent(
            "Principal Software Architect",
            "Find the design and maintainability problems that matter most, citing exact code.",
            "You have reviewed hundreds of production codebases. You care about cohesion, coupling, "
            "error handling and testability, and you ignore cosmetic nits.",
            llm,
        )
        appsec = self._agent(
            "Application Security Lead",
            "Triage static-analysis candidates and find exploitable vulnerabilities, citing exact code.",
            "You are an OWASP-minded security engineer. You think like an attacker, separate real risk "
            "from scanner noise, and always propose a concrete fix.",
            llm,
        )
        quality_task = _json_task(quality_prompt(request), architect, QualityReview)
        security_task = _json_task(security_prompt(request), appsec, SecurityReview)

        def on_task_done(output: TaskOutput) -> None:
            if output.agent == architect.role:
                progress("agents", f"Architect review done. Security lead is triaging {len(request.candidates)} "
                                   "static candidates and hunting for logic flaws...")

        progress("agents", f"Architect is reviewing {len(request.context.files)} files "
                           f"(~{request.context.tokens:,} tokens of code)...")
        Crew(agents=[architect, appsec], tasks=[quality_task, security_task], process=Process.sequential,
             verbose=self.verbose, task_callback=on_task_done).kickoff()
        return ReviewResult(
            quality=_extract_model(quality_task.output, QualityReview),
            security=_extract_model(security_task.output, SecurityReview),
        )

    def summarize(self, request: SummaryRequest, progress: ProgressFn) -> LeadSummary:
        llm = self._llm(progress)
        lead = self._agent(
            "Audit Lead",
            "Turn verified audit results into a clear, prioritised summary for engineering leadership.",
            "You write crisp executive summaries. You never overstate risk and never invent findings.",
            llm,
        )
        task = _json_task(summary_prompt(request), lead, LeadSummary)
        Crew(agents=[lead], tasks=[task], process=Process.sequential, verbose=self.verbose).kickoff()
        return _extract_model(task.output, LeadSummary)
