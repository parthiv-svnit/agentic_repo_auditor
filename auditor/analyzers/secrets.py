"""Hard-coded secret detection and redaction.

Two complementary detectors:

1. **Provider-specific patterns** (AWS, GitHub, Groq, OpenAI, Stripe, ...):
   high precision because the token formats are distinctive.
2. **Generic assignments** such as ``db_password = "..."``: kept only when the
   value is not an obvious placeholder and has enough Shannon entropy to look
   like a real credential rather than ``"xxxxxxxx"``.

The same rules power :func:`redact`, which masks every secret *before* any
code is sent to an LLM provider, so the auditor never leaks the credentials
it finds. Reports only ever contain masked values.
"""

from __future__ import annotations

import bisect
import fnmatch
import math
import re
from collections import Counter
from dataclasses import dataclass

from auditor.ingest import is_dotenv, is_test_path
from auditor.models import Category, Finding, Repository, Severity, Source, SourceFile

REDACTED = "[REDACTED]"


@dataclass(frozen=True)
class SecretRule:
    id: str
    title: str
    pattern: re.Pattern[str]
    severity: Severity
    group: int = 1  # capture group that holds the secret value
    generic: bool = False  # needs placeholder/entropy filtering


# Variable-name fragments that usually hold a credential (names, not secrets).
_SECRET_KEY_NAMES = "|".join((
    "password", "passwd", "pwd", "secret", r"api[_-]?key", "apikey", r"access[_-]?token",
    r"auth[_-]?token", r"client[_-]?secret", r"private[_-]?key",
))  # not "credentials": too often a mode, e.g. fetch(..., {credentials: "same-origin"})
_QUOTED_ASSIGNMENT = (
    rf"(?P<key>(?:{_SECRET_KEY_NAMES})[\w.-]{{0,30}})[\"']?\s{{0,5}}[:=]\s{{0,5}}[\"']([^\"'\s]{{8,200}})[\"']"
)
_BARE_ASSIGNMENT = (  # config formats where `password: value` needs no quotes
    rf"^\s*(?:export\s+)?(?P<key>[\w.-]*(?:{_SECRET_KEY_NAMES})[\w.-]{{0,30}})\s{{0,5}}[:=]\s{{0,5}}"
    r"([^\s\"'#]{8,200})\s*$"
)

# Order matters: specific rules first; overlapping matches are reported once.
RULES: tuple[SecretRule, ...] = (
    SecretRule("secret.private-key", "Private key",
               re.compile(r"(-----BEGIN[A-Z ]{0,20}PRIVATE KEY-----)"), Severity.CRITICAL),
    SecretRule("secret.aws-access-key", "AWS access key ID",
               re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b"), Severity.CRITICAL),
    SecretRule("secret.github-token", "GitHub token",
               re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})\b"), Severity.CRITICAL),
    SecretRule("secret.stripe-live-key", "Stripe live secret key",
               re.compile(r"\b((?:sk|rk)_live_[A-Za-z0-9]{20,})\b"), Severity.CRITICAL),
    SecretRule("secret.groq-api-key", "Groq API key",
               re.compile(r"\b(gsk_[A-Za-z0-9]{40,})\b"), Severity.HIGH),
    SecretRule("secret.anthropic-api-key", "Anthropic API key",
               re.compile(r"\b(sk-ant-[A-Za-z0-9_-]{32,})"), Severity.HIGH),
    SecretRule("secret.openai-api-key", "OpenAI API key",
               re.compile(r"\b(sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{32,})"), Severity.HIGH),
    SecretRule("secret.google-api-key", "Google API key",
               re.compile(r"\b(AIza[0-9A-Za-z_-]{35})\b"), Severity.HIGH),
    SecretRule("secret.slack-token", "Slack token",
               re.compile(r"\b(xox[abposr]-[A-Za-z0-9-]{10,})\b"), Severity.HIGH),
    SecretRule("secret.jwt", "JSON Web Token",
               re.compile(r"\b(eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})"), Severity.MEDIUM),
    SecretRule("secret.url-credentials", "Credentials embedded in a connection URL",
               re.compile(r"\b[a-z][a-z0-9+.-]{1,20}://[^\s:/@'\"]{1,64}:([^\s:/@'\"]{3,128})@[\w.-]+"),
               Severity.HIGH, generic=True),
    SecretRule("secret.hardcoded-credential", "Hard-coded credential",
               re.compile(_QUOTED_ASSIGNMENT, re.IGNORECASE), Severity.HIGH, group=2, generic=True),
)
_BARE_ASSIGNMENT_RULE = SecretRule(
    "secret.hardcoded-credential", "Hard-coded credential",
    re.compile(_BARE_ASSIGNMENT, re.IGNORECASE | re.MULTILINE), Severity.HIGH, group=2, generic=True,
)
_BARE_ASSIGNMENT_LANGUAGES = frozenset({"dotenv", "ini", "yaml"})

_PLACEHOLDER_HINTS = (
    "example", "your", "xxx", "changeme", "change_me", "change-me", "placeholder", "dummy",
    "sample", "redacted", "<", ">", "${", "{{", "%s", "%(", "****", "...", "todo", "fixme",
    "os.environ", "getenv", "process.env", "env(", "secrets.", "vault:",
)
_NON_SECRET_KEY_SUFFIXES = (
    "_name", "_env", "_file", "_path", "_field", "_id", "_label", "_header", "_type",
    "_length", "_len", "_url", "_endpoint", "_prompt", "_regex", "_pattern", "_hint",
)


def shannon_entropy(value: str) -> float:
    """Bits of entropy per character. Random base64 scores ~4.5-6; words ~2.5-3.5."""
    if not value:
        return 0.0
    counts = Counter(value)
    total = len(value)
    return -sum((n / total) * math.log2(n / total) for n in counts.values())


_NAME_WORDS = re.compile(r"password|passwd|secret|token|api[_-]?key|credential", re.IGNORECASE)


def looks_like_placeholder(value: str, key: str = "") -> bool:
    lowered = value.lower()
    if any(hint in lowered for hint in _PLACEHOLDER_HINTS):
        return True
    if _NAME_WORDS.search(value):  # "current-password", "new-password": field names, not credentials
        return True
    if re.fullmatch(r"[A-Z][A-Z0-9_]{3,}", value):  # an env var *name*, not a value
        return True
    if key and key.lower().endswith(_NON_SECRET_KEY_SUFFIXES):
        return True
    if value.startswith(("$", "%", "{")) or len(set(value)) <= 3:
        return True
    return shannon_entropy(value) < 2.5


def mask(value: str) -> str:
    """Show just enough to recognise a secret, never enough to use it."""
    keep = 4 if len(value) >= 16 else 2
    return f"{value[:keep]}...[{len(value)} chars]"


@dataclass(frozen=True)
class SecretMatch:
    rule: SecretRule
    line: int  # 1-based
    start: int  # absolute offsets of the secret value in the text
    end: int


def _rules_for(language: str) -> tuple[SecretRule, ...]:
    return RULES + ((_BARE_ASSIGNMENT_RULE,) if language in _BARE_ASSIGNMENT_LANGUAGES else ())


def find_secrets(text: str, language: str = "text") -> list[SecretMatch]:
    """Return non-overlapping secret matches. Scans the whole text with each
    regex (fast, done in C) and maps offsets back to line numbers."""
    line_starts = [0] + [m.end() for m in re.finditer("\n", text)]
    occupied: list[tuple[int, int]] = []
    matches: list[SecretMatch] = []
    for rule in _rules_for(language):
        for m in rule.pattern.finditer(text):
            start, end = m.span(rule.group)
            value = m.group(rule.group)
            if rule.generic:
                key = m.groupdict().get("key") or ""
                if looks_like_placeholder(value, key):
                    continue
            if any(start < o_end and o_start < end for o_start, o_end in occupied):
                continue
            occupied.append((start, end))
            line = bisect.bisect_right(line_starts, start)
            matches.append(SecretMatch(rule, line, start, end))
    return sorted(matches, key=lambda s: s.start)


_PRIVATE_KEY_BLOCK = re.compile(
    r"-----BEGIN[A-Z ]{0,20}PRIVATE KEY-----.*?-----END[A-Z ]{0,20}PRIVATE KEY-----", re.DOTALL
)


def redact(text: str, language: str = "text") -> tuple[str, int]:
    """Mask secrets while preserving line numbers (needed for grounding)."""
    count = 0

    def _blank_block(m: re.Match[str]) -> str:
        nonlocal count
        count += 1
        return "\n".join(REDACTED for _ in m.group(0).split("\n"))

    text = _PRIVATE_KEY_BLOCK.sub(_blank_block, text)
    pieces: list[str] = []
    cursor = 0
    for match in find_secrets(text, language):
        pieces.append(text[cursor:match.start])
        pieces.append(REDACTED)
        cursor = match.end
        count += 1
    pieces.append(text[cursor:])
    return "".join(pieces), count


def dotenv_is_gitignored(repo: Repository) -> bool:
    """Approximate check: does the root .gitignore exclude `.env` files?"""
    gitignore = repo.get(".gitignore")
    if gitignore is None:
        return False
    for raw in gitignore.lines:
        pattern = raw.strip()
        if not pattern or pattern.startswith(("#", "!")):
            continue
        pattern = pattern.strip("/")
        if fnmatch.fnmatch(".env", pattern) or fnmatch.fnmatch("local.env", pattern):
            return True
    return False


_ROTATE = ("Revoke and rotate this credential, remove it from the code and git history, and load it "
           "at runtime from environment variables or a secrets manager.")


def _assess(rule: SecretRule, path: str, env_gitignored: bool) -> tuple[Severity, str, str]:
    """Severity, message and advice for a secret, given where it was found."""
    exposed = f"{rule.title} appears to be hard-coded. Anyone with read access to the repository " \
              "(or its history) can use it."
    if is_dotenv(path) and env_gitignored:
        return (Severity.LOW,
                f"{rule.title} stored in a local env file. The file is git-ignored, which is the right "
                "pattern for local development.",
                "Keep it out of version control, Docker images (.dockerignore) and anything sent to "
                "third-party services.")
    if is_dotenv(path):
        return rule.severity, exposed + " The env file does not appear to be listed in .gitignore.", _ROTATE
    if is_test_path(path) and rule.generic:
        # Generic `password = "..."` patterns in tests are almost always fixtures;
        # provider-specific token formats keep their severity even in tests.
        return (Severity.LOW, exposed + " It is in test code, so it is probably a fixture; confirm it is "
                "not a real credential.", _ROTATE)
    return rule.severity, exposed, _ROTATE


def _evidence(match: SecretMatch, value: str, line_text: str) -> str:
    if match.rule.id == "secret.private-key":  # the header line itself is not secret
        return line_text.strip()[:200]
    return line_text.replace(value, mask(value)).strip()[:200]


def scan_secrets(file: SourceFile, env_gitignored: bool = False) -> list[Finding]:
    findings: list[Finding] = []
    lines = file.lines
    suffix = " in env file" if is_dotenv(file.path) else ""
    for match in find_secrets(file.content, file.language):
        value = file.content[match.start:match.end]
        line_text = lines[match.line - 1] if match.line <= len(lines) else ""
        severity, message, recommendation = _assess(match.rule, file.path, env_gitignored)
        findings.append(Finding(
            rule_id=match.rule.id,
            title=match.rule.title + suffix,
            severity=severity,
            category=Category.SECURITY,
            source=Source.STATIC,
            file=file.path,
            line=match.line,
            cwe="CWE-798",
            message=message,
            evidence=_evidence(match, value, line_text),
            recommendation=recommendation,
            confidence="medium" if (is_test_path(file.path) or match.rule.generic) else "high",
        ))
    return findings
