"""Inline suppression comments, like Bandit's ``# nosec`` or Semgrep's ``nosemgrep``.

Syntax, in any comment style (``#``, ``//``, ``/* */``, ``<!-- -->``)::

    password = "fixture-only"  # auditor: ignore[secret.hardcoded-credential] test fixture
    # auditor: ignore[py.*]
    eval(trusted_expression)
    risky_call()  # auditor: ignore            (no list: every rule on this line)

The comment applies to its own line, or to the next line when it stands on a line of its own.
Rule patterns are comma-separated and may use ``*`` wildcards.

Trust boundary: the audited code writes these comments, so a repository could try to hide
its own problems. Suppressed findings therefore stay in the report (status ``suppressed``,
with the comment as justification) and only leave the scores, the CI gate and SARIF;
CRITICAL findings cannot be suppressed at all; and ``--no-suppress`` ignores every comment.
"""

from __future__ import annotations

import fnmatch
import re
from collections.abc import Iterable, Mapping

from auditor.models import Finding, Severity, Status

_MARKER = re.compile(r"auditor:\s*ignore(?:\[([^\]\n]*)\])?", re.IGNORECASE)
_COMMENT_ONLY = re.compile(r"^\s*(?:#|//|/\*|\*|<!--|--|;)")
_NOTE_PREFIX = "Suppressed in source: "


def _directive(line: str) -> tuple[list[str], str] | None:
    """(rule patterns, comment text) if the line carries a suppression; [] patterns means all rules."""
    match = _MARKER.search(line)
    if match is None:
        return None
    patterns = [p.strip() for p in (match.group(1) or "").split(",") if p.strip()]
    # Keep only the comment itself as the justification: the code before it may hold a secret.
    return patterns, line[match.start():].strip()[:200]


def _covers(patterns: list[str], rule_id: str) -> bool:
    return not patterns or any(fnmatch.fnmatchcase(rule_id, pattern) for pattern in patterns)


def _find_directive(lines: list[str], line_number: int, rule_id: str) -> str | None:
    """The suppressing comment for a finding at `line_number`, if any."""
    candidates = [(line_number, False), (line_number - 1, True)]  # same line, or a comment line above
    for number, must_be_comment_line in candidates:
        if not 1 <= number <= len(lines):
            continue
        text = lines[number - 1]
        if must_be_comment_line and not _COMMENT_ONLY.match(text):
            continue
        directive = _directive(text)
        if directive and _covers(directive[0], rule_id):
            return directive[1]
    return None


def apply_suppressions(findings: Iterable[Finding], sources: Mapping[str, str]) -> int:
    """Mark open findings covered by a suppression comment as suppressed. Returns how many.

    `sources` maps file paths to their content; pass an empty mapping to disable suppressions.
    Idempotent, so it can run after static analysis and again after the agents.
    """
    if not sources:
        return 0
    lines_cache: dict[str, list[str]] = {}
    suppressed = 0
    for finding in findings:
        if not finding.is_active or finding.severity == Severity.CRITICAL or finding.file not in sources:
            continue
        lines = lines_cache.setdefault(finding.file, sources[finding.file].splitlines())
        comment = _find_directive(lines, finding.line, finding.rule_id)
        if comment is not None:
            finding.status = Status.SUPPRESSED
            finding.triage_note = _NOTE_PREFIX + comment
            suppressed += 1
    return suppressed
