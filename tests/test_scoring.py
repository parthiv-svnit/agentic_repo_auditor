from __future__ import annotations

from auditor.models import Category, CodeMetrics, Finding, Severity, Source, Status
from auditor.scoring import build_scorecard, grade, quality_score, rule_based_summary, security_score


def finding(severity: Severity, category: Category = Category.SECURITY, **extra) -> Finding:
    data = {"rule_id": "r", "title": "t", "severity": severity, "category": category, "source": Source.STATIC,
            "file": "a.py", "line": 1, "message": "m"}
    data.update(extra)
    return Finding(**data)


def test_clean_code_scores_perfectly():
    card = build_scorecard([], CodeMetrics())
    assert (card.security_score, card.security_grade, card.risk_level) == (100, "A", "none")


def test_single_findings_map_to_expected_scores():
    assert security_score([finding(Severity.CRITICAL)]) == 61
    assert security_score([finding(Severity.HIGH)]) == 82
    assert security_score([finding(Severity.MEDIUM)]) == 92


def test_scores_are_monotonic_and_bounded():
    findings: list[Finding] = []
    previous = 100
    for _ in range(50):
        findings.append(finding(Severity.HIGH))
        score = security_score(findings)
        assert 0 <= score <= previous
        previous = score
    assert previous == 0


def test_only_open_findings_count():
    dismissed = finding(Severity.CRITICAL, status=Status.FALSE_POSITIVE)
    rejected = finding(Severity.HIGH, status=Status.UNVERIFIED)
    assert security_score([dismissed, rejected]) == 100
    assert build_scorecard([dismissed, rejected], CodeMetrics()).risk_level == "none"


def test_lower_confidence_costs_less():
    assert security_score([finding(Severity.HIGH, confidence="medium")]) > security_score([finding(Severity.HIGH)])


def test_quality_is_normalised_by_codebase_size():
    issues = [finding(Severity.LOW, Category.QUALITY) for _ in range(20)]
    assert quality_score(issues, total_sloc=40_000) > quality_score(issues, total_sloc=1_000)


def test_risk_level_is_the_worst_open_security_finding():
    findings = [finding(Severity.MEDIUM), finding(Severity.CRITICAL, Category.QUALITY), finding(Severity.INFO)]
    assert build_scorecard(findings, CodeMetrics()).risk_level == "medium"


def test_grade_boundaries():
    assert [grade(s) for s in (100, 90, 89, 80, 70, 60, 59, 0)] == ["A", "A", "B", "B", "C", "D", "F", "F"]


def test_rule_based_summary_groups_by_rule():
    findings = [finding(Severity.LOW, Category.QUALITY, rule_id="quality.complex-function",
                        title=f"Complex function `f{i}`", id=f"F00{i}") for i in range(3)]
    findings.append(finding(Severity.HIGH, rule_id="py.sql-injection", title="SQL injection", id="F009"))
    summary = rule_based_summary(findings, build_scorecard(findings, CodeMetrics()), files=4)
    assert summary.generated_by == "rules"
    first, second = summary.remediation_plan
    assert first.finding_ids == ["F009"]
    assert second.action.startswith("Complex function (3 occurrences)")
    assert "Risk level HIGH" in summary.headline
