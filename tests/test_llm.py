from __future__ import annotations

import pytest

from auditor.llm import PROVIDERS, ProviderConfig, friendly_provider_error, validate_api_key, validate_model


@pytest.mark.parametrize(("provider", "model"), [
    ("openai", "gpt-4.1-mini"), ("openai", "openai/gpt-4.1"), ("groq", "groq/openai/gpt-oss-20b"),
    ("anthropic", "anthropic/claude-haiku-5-5"), ("openrouter", "openrouter/meta-llama/llama-3.3-70b-instruct:free"),
])
def test_models_that_stay_with_their_provider_are_accepted(provider, model):
    assert validate_model(provider, model) == model


@pytest.mark.parametrize(("provider", "model"), [
    ("openai", "ollama/llama3"),  # would make the server call its own network (SSRF)
    ("groq", "openai/gpt-4"),
    ("gemini", "gemini/../x"),
    ("openai", "gpt 4"),
    ("anthropic", "anthropic/mo\ndel"),  # header-injection shaped input
])
def test_models_that_switch_provider_or_are_malformed_are_rejected(provider, model):
    with pytest.raises(ValueError):
        validate_model(provider, model)


def test_api_keys_must_be_printable_without_spaces():
    assert validate_api_key("  sk-abc123456  ") == "sk-abc123456"
    for bad in ("short", "has space 123456", "line\nbreak123456", "x" * 301):
        with pytest.raises(ValueError):
            validate_api_key(bad)


def test_every_web_provider_links_to_its_key_page_and_has_a_usable_default():
    for spec in PROVIDERS.values():
        if spec.web:
            assert spec.key_url and spec.key_url.startswith("https://")
            assert validate_model(spec.key, spec.default_model) == spec.default_model
            assert ProviderConfig.create(spec.key, api_key="k" * 12).model == spec.default_model


class AuthenticationError(Exception):
    pass


class NotFoundError(Exception):
    pass


def test_provider_errors_become_actionable_sentences():
    assert friendly_provider_error(AuthenticationError("bad key"), "OpenAI", "gpt-4.1") == \
        "OpenAI rejected this API key. Check that it is complete and active."
    assert "does not offer the model 'x'" in friendly_provider_error(NotFoundError("404"), "Groq", "x")
    assert "rate-limited" in friendly_provider_error(RuntimeError("HTTP 429 Too Many Requests"), "Groq", "x")
