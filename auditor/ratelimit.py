"""Client-side rate limiting for token-per-minute (TPM) quotas.

Two layers of defence against HTTP 429s on free tiers:

1. **Proactive**: a sliding-window limiter that delays a request until the
   tokens spent in the last 60 seconds plus this request fit the quota.
2. **Reactive**: if the provider still answers 429, wait for the time it
   asks for ("Please try again in 7.66s") and retry a bounded number of times.

The clock and sleep functions are injectable, so the timing logic is unit
tested deterministically without real waiting.
"""

from __future__ import annotations

import hashlib
import re
import threading
import time
from collections import deque
from collections.abc import Callable


class TokenRateLimiter:
    def __init__(self, tokens_per_minute: int, window_seconds: float = 60.0,
                 clock: Callable[[], float] = time.monotonic,
                 sleep: Callable[[float], None] = time.sleep) -> None:
        if tokens_per_minute <= 0:
            raise ValueError("tokens_per_minute must be positive")
        self.capacity = tokens_per_minute
        self.window = window_seconds
        self._clock = clock
        self._sleep = sleep
        self._events: deque[tuple[float, int]] = deque()  # (timestamp, tokens)
        self._lock = threading.Lock()

    def _used(self, now: float) -> int:
        while self._events and self._events[0][0] <= now - self.window:
            self._events.popleft()
        return sum(tokens for _, tokens in self._events)

    def _wait_time(self, tokens: int, now: float) -> float:
        """Seconds until enough old events expire for `tokens` to fit."""
        excess = self._used(now) + tokens - self.capacity
        if excess <= 0:
            return 0.0
        freed = 0
        for timestamp, spent in self._events:
            freed += spent
            if freed >= excess:
                return timestamp + self.window - now
        return self.window  # unreachable while tokens <= capacity

    def acquire(self, tokens: int, on_wait: Callable[[float], None] | None = None) -> float:
        """Block until `tokens` fit in the window; returns the total seconds waited."""
        tokens = min(tokens, self.capacity)  # an oversized request can never fit: let the server decide
        waited = 0.0
        while True:
            with self._lock:
                now = self._clock()
                delay = self._wait_time(tokens, now)
                if delay <= 0:
                    self._events.append((now, tokens))
                    return waited
            if on_wait:
                on_wait(delay)
            self._sleep(delay)
            waited += delay


_LIMITERS: dict[str, TokenRateLimiter] = {}
_REGISTRY_LOCK = threading.Lock()


def shared_limiter(provider: str, api_key: str | None, tokens_per_minute: int) -> TokenRateLimiter:
    """One limiter per (provider, key): concurrent audits using the same key share
    its quota. The key is hashed so it is never held as a dictionary key."""
    digest = hashlib.sha256((api_key or "").encode()).hexdigest()[:16]
    name = f"{provider}:{digest}:{tokens_per_minute}"
    with _REGISTRY_LOCK:
        if name not in _LIMITERS:
            _LIMITERS[name] = TokenRateLimiter(tokens_per_minute)
        return _LIMITERS[name]


# "(?!s)": the "m" in "450ms" is not a minutes marker.
_RETRY_HINT = re.compile(r"try again in\s+(?:(\d+)m(?!s))?\s*(?:(\d+(?:\.\d+)?)(ms|s))?", re.IGNORECASE)
MAX_RETRY_WAIT = 90.0  # longer waits mean a daily quota is exhausted: fail fast instead


def is_rate_limit_error(error: BaseException) -> bool:
    text = str(error)
    return "RateLimit" in type(error).__name__ or "429" in text or "rate limit" in text.lower()


def parse_retry_hint(text: str) -> float | None:
    """Seconds from messages like 'try again in 7.66s', '1m2.5s' or '450ms'."""
    match = _RETRY_HINT.search(text)
    if not match or not (match.group(1) or match.group(2)):
        return None
    amount = float(match.group(2) or 0)
    return float(match.group(1) or 0) * 60 + (amount / 1000 if match.group(3) == "ms" else amount)


_TRANSIENT_MARKERS = (
    "InternalServerError", "ServiceUnavailable", "APIConnectionError", "Timeout", "BadGateway",
    " 502", " 503", " 504", "Connection reset", "forcibly closed", "10054",
)


def is_transient_error(error: BaseException) -> bool:
    """Server-side or network failures that usually succeed on retry."""
    name, text = type(error).__name__, str(error)
    return any(marker in name or marker in text for marker in _TRANSIENT_MARKERS)


def retry_delay_seconds(error: BaseException, attempt: int = 0) -> float | None:
    """How long to wait before retry number `attempt + 1`, or None to give up.

    * rate limits: wait as long as the provider asks (fail fast if that means a
      daily quota is exhausted);
    * transient server/network errors: exponential backoff, 2s, 4s, 8s...;
    * anything else (bad request, auth, ...): do not retry.
    """
    if is_rate_limit_error(error):
        hint = parse_retry_hint(str(error))
        if hint is None:
            return 10.0
        return None if hint > MAX_RETRY_WAIT else hint + 0.5  # cushion so the window has really reset
    if is_transient_error(error):
        return min(2.0 * 2**attempt, 30.0)
    return None
