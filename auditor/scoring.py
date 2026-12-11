"""Deterministic scores, grades and risk level, computed from findings.

v1 decided the risk banner by searching the LLM's prose for words like
"VULNERABILITY", which almost every security report contains, so every
audit came out "CRITICAL". Scores here are a pure function of the
structured, verified findings, so the same code always gets the same score.

    penalty = sum(severity weight x confidence factor)  over open findings
    score   = 100 * exp(-penalty / scale)

The exponential saturates: scores stay in 0-100 without clamping, the first
serious issues move the score the most, and a long tail of low-severity
noise cannot dominate. Quality uses a scale that grows with sqrt(KLOC) so a
large codebase is not punished merely for being large; security does not,
because one exploitable bug is equally serious in any size of repository.
"""

from __future__ import annotations

import math
import re
from collections import Counter, defaultdict

from auditor.models import (
    Category,
    CodeMetrics,
    ExecutiveSummary,
    Finding,
    RemediationStep,
    RiskLevel,
    Scorecard,
    Severity,
)

SEVERITY_WEIGHT = {Severity.CRITICAL: 25.0, Severity.HIGH: 10.0, Severity.MEDIUM: 4.0,
                   Severity.LOW: 1.0, Severity.INFO: 0.0}
CONFIDENCE_FACTOR = {"high": 1.0, "medium": 0.75, "low": 0.5}
SECURITY_SCALE = 50.0  # one critical -> 61, one high -> 82, one medium -> 92
QUALITY_SCALE = 60.0
GRADES = ((90, "A"), (80, "B"), (70, "C"), (60, "D"))


def penalty(findings: list[Finding]) -> float:
    return sum(SEVERITY_WEIGHT[f.severity] * CONFIDENCE_FACTOR[f.confidence] for f in findings)


def grade(score: int) -> str:
    return next((letter for threshold, letter in GRADES if score >= threshold), "F")


def security_score(findings: list[Finding]) -> int:
    open_security = [f for f in findings if f.is_active and f.category == Category.SECURITY]
    return round(100 * math.exp(-penalty(open_security) / SECURITY_SCALE))


def quality_score(findings: list[Finding], total_sloc: int) -> int:
    open_quality = [f for f in findings if f.is_active and f.category == Category.QUALITY]
    scale = QUALITY_SCALE * max(1.0, math.sqrt(total_sloc / 1000))
    return round(100 * math.exp(-penalty(open_quality) / scale))


def risk_level(findings: list[Finding]) -> RiskLevel:
    security = [f for f in findings if f.is_active and f.category == Category.SECURITY
                and f.severity != Severity.INFO]
    if not security:
        return "none"
    worst = max(security, key=lambda f: f.severity.rank).severity
    levels: dict[Severity, RiskLevel] = {Severity.CRITICAL: "critical", Severity.HIGH: "high",
                                         Severity.MEDIUM: "medium", Severity.LOW: "low"}
    return levels[worst]


def build_scorecard(findings: list[Finding], metrics: CodeMetrics) -> Scorecard:
    sec = security_score(findings)
    qual = quality_score(findings, metrics.total_sloc)
    counts = Counter(f.severity.value for f in findings if f.is_active)
    return Scorecard(
        security_score=sec, security_grade=grade(sec),
        quality_score=qual, quality_grade=grade(qual),
        risk_level=risk_level(findings),
        counts={s.value: counts.get(s.value, 0) for s in Severity},
    )


def _group_label(group: list[Finding]) -> str:
    """'Complex function `foo`' x 3 -> 'Complex function (3 occurrences)'."""
    if len(group) == 1:
        return group[0].title
    generic = re.sub(r"\s*`[^`]*`", "", group[0].title).strip()
    return f"{generic} ({len(group)} occurrences)"


def _remediation_plan(active: list[Finding]) -> list[RemediationStep]:
    groups: dict[str, list[Finding]] = defaultdict(list)
    for finding in active:
        if finding.severity != Severity.INFO:
            groups[finding.rule_id].append(finding)
    ranked = sorted(groups.values(), key=lambda g: (-g[0].severity.rank, -len(g)))[:6]
    return [
        RemediationStep(priority=index, action=f"{_group_label(group)}: {group[0].recommendation}",
                        finding_ids=[f.id for f in group[:8]])
        for index, group in enumerate(ranked, start=1)
    ]


def rule_based_summary(findings: list[Finding], scorecard: Scorecard, files: int,
                       strengths: list[str] | None = None) -> ExecutiveSummary:
    """Deterministic summary used in static mode and when the LLM summary fails."""
    active = [f for f in findings if f.is_active]
    security = sum(1 for f in active if f.category == Category.SECURITY)
    headline = (f"Risk level {scorecard.risk_level.upper()}: {security} open security and "
                f"{len(active) - security} quality findings across {files} files.")
    urgent = [f for f in active if f.severity.rank >= Severity.MEDIUM.rank][:3]
    details = ("Most urgent: " + "; ".join(f"{f.title} ({f.file}:{f.line})" for f in urgent) + "."
               if urgent else "No medium or higher severity issues were found.")
    overview = (f"Security scored {scorecard.security_score}/100 ({scorecard.security_grade}) and quality "
                f"{scorecard.quality_score}/100 ({scorecard.quality_grade}). {details}")
    return ExecutiveSummary(headline=headline, overview=overview, strengths=strengths or [],
                            remediation_plan=_remediation_plan(active), generated_by="rules")
