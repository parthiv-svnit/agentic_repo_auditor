from __future__ import annotations

import pytest

from auditor.ratelimit import TokenRateLimiter, parse_retry_hint, retry_delay_seconds, shared_limiter


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0
        self.sleeps: list[float] = []

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


def limiter(tpm: int = 10_000) -> tuple[TokenRateLimiter, FakeClock]:
    clock = FakeClock()
    return TokenRateLimiter(tpm, clock=clock, sleep=clock.sleep), clock


def test_requests_within_quota_do_not_wait():
    rl, clock = limiter()
    assert rl.acquire(4_000) == 0 and rl.acquire(6_000) == 0
    assert clock.sleeps == []


def test_waits_until_enough_old_usage_expires():
    rl, clock = limiter()
    rl.acquire(6_000)
    clock.now += 20
    rl.acquire(3_000)
    clock.now += 5
    waited = rl.acquire(5_000)  # needs the first 6k to expire: 60 - 25 = 35s
    assert waited == pytest.approx(35)
    assert clock.sleeps == [pytest.approx(35)]


def test_oversized_request_is_clamped_instead_of_waiting_forever():
    rl, clock = limiter(1_000)
    assert rl.acquire(50_000) == 0
    rl.acquire(10)
    assert clock.sleeps == [pytest.approx(60)]


def test_on_wait_callback_reports_delay():
    rl, _ = limiter(100)
    rl.acquire(100)
    seen: list[float] = []
    rl.acquire(50, on_wait=seen.append)
    assert seen == [pytest.approx(60)]


@pytest.mark.parametrize(("text", "seconds"), [
    ("Rate limit reached. Please try again in 7.66s.", 7.66),
    ("Please try again in 1m2.5s", 62.5),
    ("try again in 450ms", 0.45),
    ("Too many requests", None),
])
def test_parse_retry_hint(text: str, seconds: float | None):
    assert parse_retry_hint(text) == (pytest.approx(seconds) if seconds else None)


class RateLimitError(Exception):
    pass


def test_retry_delay_seconds():
    assert retry_delay_seconds(ValueError("bad input")) is None
    assert retry_delay_seconds(RateLimitError("try again in 3s")) == pytest.approx(3.5)
    assert retry_delay_seconds(RuntimeError("HTTP 429 Too Many Requests")) == 10.0
    assert retry_delay_seconds(RateLimitError("tokens per day exceeded, try again in 14m3s")) is None


def test_transient_errors_back_off_exponentially():
    reset = ConnectionError("[WinError 10054] An existing connection was forcibly closed by the remote host")
    assert [retry_delay_seconds(reset, attempt) for attempt in range(3)] == [2.0, 4.0, 8.0]
    assert retry_delay_seconds(RuntimeError("InternalServerError: upstream 503")) == 2.0
    assert retry_delay_seconds(RuntimeError("AuthenticationError: invalid key")) is None


def test_shared_limiter_is_per_provider_and_key():
    assert shared_limiter("groq", "k1", 12_000) is shared_limiter("groq", "k1", 12_000)
    assert shared_limiter("groq", "k1", 12_000) is not shared_limiter("groq", "k2", 12_000)
