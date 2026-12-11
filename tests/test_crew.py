"""CrewAI integration seams, tested without network calls (CrewAI's LLM.call is stubbed)."""

from __future__ import annotations

import pytest

crewai = pytest.importorskip("crewai")

from crewai import LLM  # noqa: E402
from crewai.tasks.task_output import TaskOutput  # noqa: E402

from auditor import crew  # noqa: E402
from auditor.crew import CrewReviewer, PacedLLM, _extract_model, _json_task, schema_guardrail  # noqa: E402
from auditor.llm import PROVIDERS, ProviderConfig  # noqa: E402
from auditor.ratelimit import TokenRateLimiter  # noqa: E402
from auditor.review import QualityReview  # noqa: E402


class RateLimitError(Exception):
    pass


def paced(limiter: TokenRateLimiter | None = None, messages: list[str] | None = None) -> PacedLLM:
    sink = messages if messages is not None else []
    return PacedLLM(model="groq/openai/gpt-oss-120b", api_key="test", limiter=limiter,
                    notify=sink.append, reserve_output_tokens=100)


def test_retries_rate_limits_using_the_providers_hint(monkeypatch: pytest.MonkeyPatch):
    calls: list[int] = []

    def flaky(self, messages, *args, **kwargs):
        calls.append(1)
        if len(calls) < 3:
            raise RateLimitError("Rate limit reached. Please try again in 2.5s")
        return "ok"

    sleeps: list[float] = []
    monkeypatch.setattr(LLM, "call", flaky)
    monkeypatch.setattr(crew.time, "sleep", sleeps.append)
    messages: list[str] = []
    assert paced(messages=messages).call([{"role": "user", "content": "hi"}]) == "ok"
    assert len(calls) == 3 and sleeps == [3.0, 3.0]
    assert all("rate limit hit; retrying in 3s" in m for m in messages)


@pytest.mark.parametrize("provider", sorted(PROVIDERS))
def test_every_provider_gets_a_paced_litellm_client(provider: str):
    # CrewAI 1.x would otherwise build its own native client for openai/anthropic/gemini models:
    # not a PacedLLM (no pacing or retries) and, for some providers, an SDK we do not install.
    # auditor: ignore[secret.hardcoded-credential] test fixture, not a real secret
    config = ProviderConfig.create(provider, api_key="test-key-not-real-0000000000000000")
    llm = CrewReviewer(config)._llm(lambda stage, message: None)
    assert isinstance(llm, PacedLLM) and llm.is_litellm


def test_retries_transient_connection_errors(monkeypatch: pytest.MonkeyPatch):
    calls: list[int] = []

    def reset_once(self, messages, *args, **kwargs):
        calls.append(1)
        if len(calls) == 1:
            raise ConnectionError("[WinError 10054] An existing connection was forcibly closed by the remote host")
        return "ok"

    sleeps: list[float] = []
    monkeypatch.setattr(LLM, "call", reset_once)
    monkeypatch.setattr(crew.time, "sleep", sleeps.append)
    assert paced().call("hi") == "ok" and sleeps == [2.0]


def test_non_rate_limit_errors_are_not_retried(monkeypatch: pytest.MonkeyPatch):
    def broken(self, messages, *args, **kwargs):
        raise ValueError("invalid request")

    monkeypatch.setattr(LLM, "call", broken)
    with pytest.raises(ValueError):
        paced().call("hello")


def test_calls_are_paced_through_the_limiter(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(LLM, "call", lambda self, messages, *a, **k: "ok")
    acquired: list[int] = []

    class RecordingLimiter(TokenRateLimiter):
        def acquire(self, tokens, on_wait=None):
            acquired.append(tokens)
            return 0.0

    paced(RecordingLimiter(12_000)).call("x" * 350)
    assert acquired == [100 + 100]  # 350 chars / 3.5 + reserved output tokens


def test_extract_model_falls_back_to_raw_json():
    output = TaskOutput(description="d", agent="a", raw='Final answer:\n{"summary": "ok", "findings": []}')
    assert _extract_model(output, QualityReview).summary == "ok"
    with pytest.raises(ValueError):
        _extract_model(TaskOutput(description="d", agent="a", raw="no json here"), QualityReview)


def test_schema_guardrail_accepts_valid_json_and_explains_invalid_json():
    guard = schema_guardrail(QualityReview)
    ok, normalised = guard(TaskOutput(description="d", agent="a", raw='```json\n{"summary": "fine"}\n```'))
    assert ok and QualityReview.model_validate_json(normalised).summary == "fine"
    ok, error = guard(TaskOutput(description="d", agent="a", raw='{"findings": [{"line": 3}]}'))
    assert not ok and "does not match the schema" in error


def test_json_tasks_accept_our_guardrail():
    reviewer = CrewReviewer(ProviderConfig.create("groq", api_key="test"))
    agent = reviewer._agent("Role", "Goal", "Backstory", reviewer._llm(lambda *_: None))
    task = _json_task("Describe the code", agent, QualityReview)
    assert task.guardrail_max_retries == 1 and task.context == []


def test_reviewer_never_exposes_the_api_key():
    reviewer = CrewReviewer(ProviderConfig.create("groq", api_key="gsk_secret_value"))
    assert "gsk_secret_value" not in repr(reviewer.config)
    assert reviewer.label == "Groq · groq/openai/gpt-oss-120b"
