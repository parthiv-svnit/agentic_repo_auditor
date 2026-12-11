"""LLM provider registry and per-run configuration (no CrewAI import here).

Configuration is an explicit object passed down the call chain rather than
process-wide environment variables. In v1 the UI wrote API keys into
``os.environ``, which in a multi-user web deployment leaks one user's
key into every other user's session.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field, replace
from typing import Any


@dataclass(frozen=True)
class ProviderSpec:
    key: str
    label: str
    default_model: str
    api_key_env: str | None
    key_url: str | None
    context_budget: int  # tokens of code sent to each review agent
    tpm_limit: int | None = None  # client-side pacing for free tiers
    base_url: str | None = None
    model_prefix: str = ""  # LiteLLM routes on this prefix; user-chosen models must keep it
    note: str = ""  # shown next to the provider in the UI
    suggested_models: tuple[str, ...] = ()
    web: bool = True  # offered on the website (a server cannot reach a user's local Ollama)


PROVIDERS: dict[str, ProviderSpec] = {
    spec.key: spec
    for spec in (
        # Groq free tier for openai/gpt-oss-120b: 8k tokens/minute, 1k requests/day
        # (read from the x-ratelimit-* response headers). Llama 3.3 70B was retired.
        ProviderSpec("groq", "Groq", "groq/openai/gpt-oss-120b", "GROQ_API_KEY", "https://console.groq.com/keys",
                     context_budget=3_000, tpm_limit=8_000, model_prefix="groq/", note="Free tier",
                     suggested_models=("groq/openai/gpt-oss-120b", "groq/openai/gpt-oss-20b", "groq/qwen/qwen3.8-27b")),
        ProviderSpec("gemini", "Google Gemini", "gemini/gemini-2.5-flash", "GEMINI_API_KEY",
                     "https://aistudio.google.com/apikey", context_budget=24_000, model_prefix="gemini/",
                     note="Free tier", suggested_models=("gemini/gemini-2.5-flash", "gemini/gemini-2.5-pro")),
        ProviderSpec("openrouter", "OpenRouter", "openrouter/meta-llama/llama-3.3-70b-instruct:free",
                     "OPENROUTER_API_KEY", "https://openrouter.ai/keys", context_budget=8_000,
                     model_prefix="openrouter/", note="Free models available",
                     suggested_models=("openrouter/meta-llama/llama-3.3-70b-instruct:free",)),
        ProviderSpec("openai", "OpenAI", "gpt-4.1-mini", "OPENAI_API_KEY", "https://platform.openai.com/api-keys",
                     context_budget=24_000, model_prefix="openai/", note="Paid",
                     suggested_models=("gpt-4.1-mini", "gpt-4.1", "gpt-4o-mini")),
        ProviderSpec("anthropic", "Anthropic Claude", "anthropic/claude-sonnet-5-5", "ANTHROPIC_API_KEY",
                     "https://console.anthropic.com/settings/keys", context_budget=24_000, model_prefix="anthropic/",
                     note="Paid", suggested_models=("anthropic/claude-sonnet-5-5", "anthropic/claude-haiku-5-5",
                                                    "anthropic/claude-opus-5-5")),
        ProviderSpec("ollama", "Ollama (local)", "ollama/llama3.2", None, None, context_budget=6_000,
                     base_url="http://localhost:11434", model_prefix="ollama/", note="Runs on your machine", web=False),
    )
}
DEFAULT_PROVIDER = "groq"
_MODEL_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,119}$")
_API_KEY = re.compile(r"^[\x21-\x7e]{8,300}$")  # printable ASCII, no spaces or newlines


def validate_model(provider: str, model: str) -> str:
    """Accept a user-chosen model only if it stays with the chosen provider.

    LiteLLM picks the backend from the model prefix, so without this check a web user
    could choose "OpenAI" and then the model ``ollama/x`` (or any other prefix), making
    the *server* send requests to its own local network: server-side request forgery.
    """
    spec = PROVIDERS[provider]
    model = model.strip()
    if not _MODEL_NAME.fullmatch(model) or ".." in model:
        raise ValueError("That model name is not valid.")
    bare_openai = provider == "openai" and "/" not in model  # "gpt-4.1-mini" is OpenAI's own name
    if not (model.startswith(spec.model_prefix) or bare_openai):
        raise ValueError(f"{spec.label} model names start with '{spec.model_prefix}'.")
    return model


def validate_api_key(api_key: str) -> str:
    api_key = api_key.strip()
    if not _API_KEY.fullmatch(api_key):
        raise ValueError("That API key does not look valid (no spaces; 8-300 characters).")
    return api_key


def _first(*values: object) -> Any:
    """First value that is set (not None / empty), else None."""
    return next((v for v in values if v not in (None, "")), None)


@dataclass(frozen=True)
class ProviderConfig:
    provider: str
    model: str
    api_key: str | None = field(default=None, repr=False)  # never appears in logs or tracebacks
    base_url: str | None = None
    context_budget: int = 3_500
    tpm_limit: int | None = None
    temperature: float = 0.1
    max_output_tokens: int = 3_500

    @property
    def spec(self) -> ProviderSpec:
        return PROVIDERS[self.provider]

    @property
    def label(self) -> str:
        return f"{self.spec.label} · {self.model}"

    @property
    def ready(self) -> bool:
        return self.spec.api_key_env is None or bool(self.api_key)

    @classmethod
    def create(cls, provider: str = DEFAULT_PROVIDER, *, model: str | None = None, api_key: str | None = None,
               context_budget: int | None = None, tpm_limit: int | None = None,
               base_url: str | None = None) -> ProviderConfig:
        """Build a config; anything not given explicitly falls back to env vars, then defaults."""
        if provider not in PROVIDERS:
            raise ValueError(f"Unknown provider '{provider}'. Choose from: {', '.join(PROVIDERS)}")
        spec = PROVIDERS[provider]
        prefix = provider.upper()
        return cls(
            provider=provider,
            model=_first(model, os.getenv(f"{prefix}_MODEL"), spec.default_model),
            api_key=_first(api_key, os.getenv(spec.api_key_env or "_UNSET_")),
            base_url=_first(base_url, os.getenv(f"{prefix}_BASE_URL"), spec.base_url),
            context_budget=int(_first(context_budget, os.getenv("AUDITOR_CONTEXT_TOKENS"), spec.context_budget)),
            tpm_limit=spec.tpm_limit if tpm_limit is None else tpm_limit,
        )

    def with_overrides(self, **changes: object) -> ProviderConfig:
        return replace(self, **changes)


def model_options(model: str) -> dict[str, Any]:
    """Extra request options for specific models.

    gpt-oss is a reasoning model. Measured on Groq with a 2,500-token output cap,
    the default effort spent ~1,950 tokens on hidden reasoning and the JSON
    answer was truncated (finish_reason=length); at "low" effort reasoning took
    ~475 tokens and the answer completed. LiteLLM 1.74 does not know Groq
    accepts this parameter and CrewAI enables drop_params, which would silently
    discard it, so it is explicitly allowed.
    """
    if "gpt-oss" in model:
        return {"reasoning_effort": "low", "allowed_openai_params": ["reasoning_effort"]}
    return {}


def quiet_crewai() -> None:
    """Privacy defaults, applied before CrewAI is imported.

    * no anonymous telemetry: a code auditor should not phone home;
    * no execution tracing; CrewAI 0.19x also blocks for 20s on stdin after
      a user's first run to offer trace upload. ``CREWAI_TESTING`` is the only
      switch that disables that prompt, which would otherwise stall a server.
    Uses setdefault, so an explicit environment setting always wins.
    """
    for key, value in {
        "CREWAI_DISABLE_TELEMETRY": "true",
        "OTEL_SDK_DISABLED": "true",
        "CREWAI_TRACING_ENABLED": "false",
        "CREWAI_TESTING": "true",
        "LITELLM_LOG": "ERROR",
    }.items():
        os.environ.setdefault(key, value)


def friendly_provider_error(error: BaseException, label: str, model: str) -> str:
    """Turn a provider/LiteLLM exception into one short sentence a user can act on."""
    name, text = type(error).__name__, str(error)
    lowered = text.lower()
    if "Authentication" in name or " 401" in text or "invalid api key" in lowered or "invalid x-api-key" in lowered:
        return f"{label} rejected this API key. Check that it is complete and active."
    if "PermissionDenied" in name or " 403" in text:
        return f"This {label} key is not allowed to use {model}."
    if "NotFound" in name or "model_not_found" in lowered or "does not exist" in lowered:
        return f"{label} does not offer the model '{model}', or this key cannot use it."
    if "RateLimit" in name or " 429" in text:
        return f"{label} rate-limited this key. Wait a minute and try again."
    if "Timeout" in name or "APIConnection" in name or "ServiceUnavailable" in name:
        return f"Could not reach {label}. Try again in a moment."
    first_line = text.strip().splitlines()[0] if text.strip() else name
    return f"{label} returned an error: {first_line[:200]}"


def verify_credentials(config: ProviderConfig, timeout: float = 20.0) -> str:
    """Make the smallest possible request with this key and model.

    Returns "ok", or "rate_limited" (the key works but is busy). Raises ValueError with a
    friendly message otherwise. Used by the website's "Test key" button, so a bad key fails
    in two seconds instead of two minutes into an audit.
    """
    quiet_crewai()
    import litellm  # heavy import; only needed when a key is actually tested

    litellm.suppress_debug_info = True  # no "Give Feedback / Get Help" banners in server logs
    try:
        litellm.completion(model=config.model, api_key=config.api_key, base_url=config.base_url,
                           messages=[{"role": "user", "content": "Reply with the word OK."}],
                           max_tokens=16, timeout=timeout, **model_options(config.model))
    except Exception as exc:
        if "RateLimit" in type(exc).__name__:
            return "rate_limited"
        raise ValueError(friendly_provider_error(exc, config.spec.label, config.model)) from exc
    return "ok"
