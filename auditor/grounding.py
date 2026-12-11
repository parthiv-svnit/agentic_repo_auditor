"""Grounding: an LLM claim is accepted only if its evidence is really in the code.

Version 1 of this project shipped a report claiming ``audit_crew.py`` used
``pickle``. It never did. LLMs produce plausible findings with invented
files, lines or code, so every agent finding must quote verbatim evidence,
and this module checks that quote against the exact (redacted) lines the
model was shown:

1. the cited file must be one that was in the model's context;
2. the evidence must match a shown line near the cited line (within ±3),
   exactly after whitespace normalisation or fuzzily (difflib ratio >= 0.85);
3. failing that, an exact match elsewhere in the shown code is accepted
   with the line number corrected (models often miscount lines);
4. otherwise the claim is rejected. It is kept in the report's appendix for
   transparency, but excluded from scores, summaries and SARIF.

This module also applies the security agent's triage verdicts to static
findings, with one hard rule: an LLM can never dismiss a CRITICAL finding
or create one. Critical severity is reserved for deterministic evidence.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from difflib import SequenceMatcher

from auditor.analyzers.secrets import redact
from auditor.context import ContextFile, LLMContext
from auditor.models import Category, Finding, Severity, Source, Status
from auditor.review import LLMFinding, TriageVerdict

NEAR_WINDOW = 3
FUZZY_THRESHOLD = 0.85
MIN_SUBSTRING = 8  # shorter quotes must match a whole line, not just a fragment
DUPLICATE_WINDOW = 2
_LINE_PREFIX = re.compile(r"^\s*\d+\s*\|\s?")  # "42 | code" copied from the listing


def normalise(text: str) -> str:
    return " ".join(_LINE_PREFIX.sub("", text).split())


def _evidence_line(evidence: str) -> str:
    """The first non-trivial line of the quote, without fences or margins."""
    for raw in evidence.strip().strip("`").splitlines():
        line = normalise(raw)
        if line and not line.startswith("```") and line not in {"{", "}", "(", ")", "...", "pass"}:
            return line
    return ""


def resolve_path(cited: str, context: LLMContext) -> str | None:
    path = cited.strip().strip("`'\"").replace("\\", "/").removeprefix("./").lstrip("/")
    if path in context.files:
        return path
    matches = [p for p in context.files if p.endswith("/" + path) or path.endswith("/" + p)]
    return matches[0] if len(matches) == 1 else None


def _matches(quote: str, line: str) -> bool:
    return quote == line or (len(quote) >= MIN_SUBSTRING and quote in line)


@dataclass(frozen=True)
class Location:
    line: int
    kind: str  # "exact" | "relocated" | "fuzzy"


def _shown_lines(file: ContextFile) -> list[tuple[int, str]]:
    return [(n, normalise(file.lines[n - 1])) for start, end in file.ranges for n in range(start, end + 1)]


def _exact_near(quote: str, near: list[tuple[int, str]]) -> Location | None:
    hit = next((number for number, text in near if _matches(quote, text)), None)
    return Location(hit, "exact") if hit is not None else None


def _exact_anywhere(quote: str, shown: list[tuple[int, str]], cited: int) -> Location | None:
    hits = [number for number, text in shown if _matches(quote, text)]
    return Location(min(hits, key=lambda n: abs(n - cited)), "relocated") if hits else None


def _fuzzy_near(quote: str, near: list[tuple[int, str]]) -> Location | None:
    scored = [(SequenceMatcher(None, quote, text).ratio(), number) for number, text in near if text]
    best = max(scored, default=(0.0, 0))
    return Location(best[1], "fuzzy") if best[0] >= FUZZY_THRESHOLD else None


def locate(quote: str, file: ContextFile, cited_line: int) -> Location | None:
    """Exact match near the cited line, else exact anywhere shown, else fuzzy near."""
    shown = _shown_lines(file)
    near = sorted((pair for pair in shown if abs(pair[0] - cited_line) <= NEAR_WINDOW),
                  key=lambda pair: abs(pair[0] - cited_line))
    return _exact_near(quote, near) or _exact_anywhere(quote, shown, cited_line) or _fuzzy_near(quote, near)


@dataclass
class GroundingOutcome:
    verified: list[Finding] = field(default_factory=list)
    rejected: list[Finding] = field(default_factory=list)
    duplicates: int = 0


def _as_cited(claim: LLMFinding, category: Category, reason: str) -> Finding:
    """The claim exactly as the model stated it, marked unverified until proven."""
    severity = Severity.parse(claim.severity, default=Severity.MEDIUM)
    if severity == Severity.CRITICAL:  # critical is reserved for deterministic evidence
        severity = Severity.HIGH
    return Finding(
        rule_id=f"llm.{category.value}", title=claim.title.strip()[:140] or "Untitled finding",
        severity=severity, category=category, source=Source.LLM, file=claim.file.strip() or "?",
        line=claim.line, cwe=claim.cwe if category == Category.SECURITY else None,
        message=(claim.explanation or claim.title).strip(), evidence=redact(claim.evidence.strip())[0][:200],
        recommendation=claim.recommendation.strip(), fix=(claim.fix or "").strip() or None,
        confidence="low", status=Status.UNVERIFIED, triage_note=reason,
    )


# Keyword -> issue class, used to tell "same bug reported twice" from "two bugs on one line".
_ISSUE_CLASSES: tuple[tuple[re.Pattern[str], str], ...] = tuple((re.compile(p, re.IGNORECASE), c) for p, c in (
    (r"sql", "CWE-89"),
    (r"(path|directory) traversal|path (concatenation|validation|injection)|unvalidated (file ?)?(path|name)",
     "CWE-22"),
    (r"curl|wget|remote script|download(ed)? (and|then) (run|execut)", "CWE-494"),
    (r"ssrf|server.side request forgery", "CWE-918"),
    (r"command|shell|subprocess|os\.system|child.process", "CWE-78"),
    (r"pickle|deserial|yaml|marshal", "CWE-502"),
    (r"template", "CWE-1336"),
    (r"xss|cross.site scripting|innerhtml|html", "CWE-79"),
    (r"\btls\b|\bssl\b|certificate|verif", "CWE-295"),
    (r"debug", "CWE-489"),
    (r"\broot\b", "CWE-250"),
    (r"secret|credential|api.?key|access.key|password|hard.?coded", "CWE-798"),
    (r"\beval\b|exec\(", "CWE-95"),
    (r"md5|sha-?1|weak hash", "CWE-327"),
    (r"complex|too long|nesting|god (function|class)", "complexity"),
    (r"except|error handling|swallow", "error-handling"),
    (r"mutable.default", "mutable-default"),
))


def issue_classes(finding: Finding) -> set[str]:
    text = f"{finding.title} {finding.rule_id}"
    classes = {cls for pattern, cls in _ISSUE_CLASSES if pattern.search(text)}
    return classes | ({finding.cwe} if finding.cwe else set())


def _is_duplicate(finding: Finding, existing: list[Finding]) -> bool:
    """Same file, (almost) the same line and the same kind of issue, in any category.

    Location alone is not enough: in a real run an SSRF and a disabled-TLS bug sat on
    the same line. Category is ignored because the architect agent re-reported every
    security finding as a "quality" issue despite being told not to.
    """
    classes = issue_classes(finding)
    return bool(classes) and any(
        other.file == finding.file and abs(other.line - finding.line) <= DUPLICATE_WINDOW
        and classes & issue_classes(other)
        for other in existing
    )


def _verify(claim: LLMFinding, context: LLMContext) -> tuple[str, Location] | str:
    """Return (path, location) for a grounded claim, or the rejection reason."""
    path = resolve_path(claim.file, context)
    if path is None:
        return "Cited file was not in the reviewed code."
    quote = _evidence_line(claim.evidence)
    if not quote:
        return "No code evidence was quoted."
    location = locate(quote, context.files[path], claim.line)
    if location is None:
        return "Quoted evidence does not appear in the reviewed code."
    return path, location


def ground_claims(claims: list[tuple[LLMFinding, Category]], context: LLMContext,
                  static_findings: list[Finding]) -> GroundingOutcome:
    outcome = GroundingOutcome()
    for claim, category in claims:
        result = _verify(claim, context)
        if isinstance(result, str):
            outcome.rejected.append(_as_cited(claim, category, result))
            continue
        path, location = result
        moved = location.line != claim.line
        finding = _as_cited(claim, category, "").model_copy(update={
            "file": path,
            "line": location.line,
            "evidence": redact(context.files[path].lines[location.line - 1].strip())[0][:200],
            "status": Status.OPEN,
            "confidence": "high" if location.kind == "exact" and not moved else "medium",
            "triage_note": f"Line corrected from {claim.line} to {location.line}." if moved else None,
        })
        if _is_duplicate(finding, static_findings + outcome.verified):
            outcome.duplicates += 1
            continue
        outcome.verified.append(finding)
    return outcome


def is_protected(finding: Finding) -> bool:
    """Deterministic findings an LLM may dispute but never silence: anything critical,
    and high-severity results of high-confidence rules. In a real run the triage
    agent dismissed a genuine GitHub Actions script injection ("the echoed title
    is not executed as code"), which is exactly the failure this guards against."""
    return finding.severity == Severity.CRITICAL or (
        finding.severity == Severity.HIGH and finding.confidence == "high")


@dataclass
class TriageOutcome:
    triaged: int = 0
    dismissed: int = 0
    disputed: int = 0


def apply_triage(static_findings: list[Finding], verdicts: list[TriageVerdict], asked: set[str]) -> TriageOutcome:
    """Apply verdicts to the static findings we asked about."""
    by_id = {f.id: f for f in static_findings if f.id in asked}
    outcome = TriageOutcome()
    for verdict in verdicts:
        finding = by_id.pop(verdict.id, None)  # pop: one verdict per finding
        if finding is None:
            continue
        outcome.triaged += 1
        rationale = verdict.rationale.strip()[:400] or "no rationale given"
        if verdict.verdict == "false_positive" and is_protected(finding):
            outcome.disputed += 1
            finding.triage_note = (f"Disputed by the triage agent ({rationale}). Kept open: high-severity "
                                   "findings from high-confidence rules require human review.")
        elif verdict.verdict == "false_positive":
            outcome.dismissed += 1
            finding.status = Status.FALSE_POSITIVE
            finding.triage_note = rationale
        else:
            finding.triage_note = f"{verdict.verdict.replace('_', ' ').capitalize()}: {rationale}"
    return outcome
