from __future__ import annotations

from conftest import assignment, aws_key, fake_token, groq_key, make_file, make_repo

from auditor.analyzers.secrets import (
    REDACTED,
    dotenv_is_gitignored,
    find_secrets,
    mask,
    redact,
    scan_secrets,
    shannon_entropy,
)
from auditor.models import Severity

PRIVATE_KEY_HEADER = "-----BEGIN " + "RSA PRIVATE KEY-----"
PRIVATE_KEY_FOOTER = "-----END " + "RSA PRIVATE KEY-----"


def rule_ids(text: str, language: str = "python") -> list[str]:
    return [m.rule.id for m in find_secrets(text, language)]


def test_detects_provider_specific_tokens():
    text = "\n".join([
        assignment("aws", aws_key()),
        assignment("gh", fake_token("ghp_", 36)),
        assignment("groq", groq_key()),
        PRIVATE_KEY_HEADER,
    ])
    assert rule_ids(text) == [
        "secret.aws-access-key", "secret.github-token", "secret.groq-api-key", "secret.private-key",
    ]


def test_ignores_placeholders_and_references():
    text = "\n".join([
        assignment("api_key", "your_api_key_here"),
        assignment("password", "xxxxxxxxxxxx"),
        assignment("secret_name", "prod/database/credentials"),
        assignment("api_key_env", "GROQ_API_KEY"),
        'password = os.environ["DB_PASSWORD"]',
        "GROQ_API_KEY=gsk_your_groq_api_key_here",
        'fetch(url, { credentials: "same-origin" })',  # real-run false positive in our own front end
        'input.setAttribute("autocomplete", signup ? "new-password" : "current-password");',  # ternary ":"
    ])
    assert rule_ids(text) == []


def test_generic_credentials_need_some_entropy():
    assert rule_ids(assignment("db_password", "Xk9#mP2vL8qR")) == ["secret.hardcoded-credential"]
    assert rule_ids(assignment("db_password", "aaaaaaaaaa")) == []


def test_unquoted_values_only_count_in_config_formats():
    line = "API_KEY: s3cr3tV4lu3xyz"
    assert rule_ids(line, "yaml") == ["secret.hardcoded-credential"]
    assert rule_ids(line, "python") == []


def test_overlapping_rules_report_once():
    anthropic_style = fake_token("sk-ant-", 40)
    assert rule_ids(assignment("key", anthropic_style)) == ["secret.anthropic-api-key"]


def test_shannon_entropy():
    assert shannon_entropy("") == 0
    assert shannon_entropy("aaaa") == 0
    assert shannon_entropy("abcd") == 2


def test_mask_never_reveals_usable_secret():
    secret = groq_key()
    masked = mask(secret)
    assert secret not in masked and secret[6:] not in masked
    assert masked.startswith("gsk_") and str(len(secret)) in masked


def test_redact_masks_secrets_and_preserves_line_numbers():
    text = "\n".join(["line one", PRIVATE_KEY_HEADER, "MIIEowIBAAKCAQEA", "abc123", PRIVATE_KEY_FOOTER,
                      assignment("token", groq_key()), "last line"])
    redacted, count = redact(text)
    assert count == 2
    assert len(redacted.splitlines()) == len(text.splitlines())
    assert groq_key() not in redacted and "MIIEowIBAAKCAQEA" not in redacted
    assert redacted.splitlines()[-1] == "last line" and REDACTED in redacted


def test_findings_never_contain_the_raw_secret():
    file = make_file("settings.py", assignment("GROQ", groq_key()) + "\n")
    [finding] = scan_secrets(file)
    assert groq_key() not in finding.evidence
    assert finding.severity == Severity.HIGH and finding.cwe == "CWE-798"


def test_env_file_severity_depends_on_gitignore():
    env = f"GROQ_API_KEY={groq_key()}\n"
    ignored = make_repo({".env": env, ".gitignore": ".env\n"})
    tracked = make_repo({".env": env})
    assert dotenv_is_gitignored(ignored) and not dotenv_is_gitignored(tracked)
    assert scan_secrets(ignored.get(".env"), env_gitignored=True)[0].severity == Severity.LOW
    assert scan_secrets(tracked.get(".env"), env_gitignored=False)[0].severity == Severity.HIGH


def test_env_example_templates_are_treated_as_committed_files():
    template = make_file(".env.example", f"GROQ_API_KEY={groq_key()}\n")
    assert scan_secrets(template, env_gitignored=True)[0].severity == Severity.HIGH


def test_generic_matches_in_tests_are_low_but_provider_tokens_are_not():
    generic = make_file("tests/test_login.py", assignment("password", "Xk9#mP2vL8qR") + "\n")
    provider = make_file("tests/test_client.py", assignment("token", groq_key()) + "\n")
    assert scan_secrets(generic)[0].severity == Severity.LOW
    assert scan_secrets(provider)[0].severity == Severity.HIGH
