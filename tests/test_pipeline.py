"""End-to-end pipeline tests with a scripted reviewer (no network, no CrewAI)."""

from __future__ import annotations

from pathlib import Path

import pytest
from conftest import aws_key, groq_key

from auditor.ingest import load_directory
from auditor.models import AuditReport, Source, Status
from auditor.pipeline import run_audit
from auditor.report import render_json
from auditor.review import (
    LeadSummary,
    PlanStep,
    QualityReview,
    ReviewRequest,
    ReviewResult,
    SecurityReview,
    SummaryRequest,
)


class FakeReviewer:
    """Behaves like the CrewAI reviewer: one real and one hallucinated claim per agent."""

    label = "Fake · scripted-model"

    def __init__(self, fail_review: Exception | None = None, fail_summary: bool = False) -> None:
        self.fail_review = fail_review
        self.fail_summary = fail_summary
        self.requests: list[ReviewRequest] = []

    def review(self, request: ReviewRequest, progress) -> ReviewResult:
        self.requests.append(request)
        if self.fail_review:
            raise self.fail_review
        shell = next(c for c in request.candidates if c.rule_id == "py.subprocess-shell")
        tls = next(c for c in request.candidates if c.rule_id == "py.tls-verify-disabled")
        return ReviewResult(
            quality=QualityReview.model_validate({
                "summary": "Small Flask app with mixed concerns.",
                "strengths": ["Short, readable functions"],
                "quality_score": 70,
                "findings": [
                    {"file": "app.py", "line": 39, "title": "Path traversal risk in delete_file",
                     "severity": "medium", "evidence": 'os.remove(os.path.join("/srv/uploads", name))'},
                    {"file": "app.py", "line": 3, "title": "Global state everywhere", "severity": "low",
                     "evidence": "GLOBAL_CACHE = {}"},  # hallucinated
                ],
            }),
            security=SecurityReview.model_validate({
                "summary": "Several injection risks.",
                "triage": [{"id": shell.id, "verdict": "false_positive", "rationale": "internal tool only"},
                           {"id": tls.id, "verdict": "false_positive", "rationale": "talks to a test stub"}],
                "findings": [
                    {"file": "app.py", "line": 38, "title": "Path traversal in delete_file", "severity": "high",
                     "cwe": "22", "evidence": 'os.remove(os.path.join("/srv/uploads", name))'},
                    {"file": "auth.py", "line": 10, "title": "Hard-coded admin bypass", "severity": "critical",
                     "evidence": "if user == 'admin': return True"},  # file does not exist
                ],
            }),
        )

    def summarize(self, request: SummaryRequest, progress) -> LeadSummary:
        if self.fail_summary:
            raise RuntimeError("summary model unavailable")
        first = request.findings[0].id
        return LeadSummary(headline="Fix injection issues first.", overview="Overview text.",
                           remediation_plan=[PlanStep(priority=1, action="Parameterise SQL",
                                                      finding_ids=[first, "F777"])])


EXPECTED_STATIC_RULES = {
    "py.sql-injection", "py.subprocess-shell", "py.insecure-deserialization", "py.yaml-unsafe-load",
    "py.tls-verify-disabled", "py.ssti", "py.debug-enabled", "secret.aws-access-key", "secret.groq-api-key",
    "docker.runs-as-root", "supply-chain.curl-pipe-shell", "gha.script-injection", "gha.unpinned-action",
    "js.html-injection", "js.command-injection",
}


def test_static_audit_finds_the_seeded_vulnerabilities(vulnerable_dir: Path):
    report = run_audit(load_directory(vulnerable_dir))
    assert report.mode == "static" and report.llm is None
    assert {f.rule_id for f in report.findings} >= EXPECTED_STATIC_RULES
    assert not any(f.file.startswith(("node_modules/", "venv/")) for f in report.findings)
    assert len({f.id for f in report.findings}) == len(report.findings)
    assert report.scorecard.risk_level == "critical"  # the AWS key
    assert report.summary.generated_by == "rules"


def test_safe_code_produces_no_security_findings(vulnerable_dir: Path):
    report = run_audit(load_directory(vulnerable_dir))
    assert not [f for f in report.findings if f.file == "safe.py"]


def test_reports_never_contain_raw_secrets(vulnerable_dir: Path):
    payload = render_json(run_audit(load_directory(vulnerable_dir), reviewer=FakeReviewer()))
    assert groq_key() not in payload and aws_key() not in payload


def test_hybrid_audit_grounds_claims_and_applies_triage(vulnerable_dir: Path):
    reviewer = FakeReviewer()
    report = run_audit(load_directory(vulnerable_dir), reviewer=reviewer)
    info = report.llm
    assert report.mode == "hybrid"
    assert (info.claims_total, info.claims_verified, info.claims_rejected, info.claims_duplicate) == (4, 1, 2, 1)
    assert (info.triaged, info.dismissed, info.disputed) == (2, 1, 1)

    # Both agents cite the os.remove line; security claims are grounded first, so the
    # architect's copy is the duplicate and the finding keeps its security label.
    [verified] = [f for f in report.findings if f.source == Source.LLM and f.is_active]
    assert (verified.id, verified.category.value, verified.cwe, verified.line) == ("L001", "security", "CWE-22", 39)
    assert "corrected from 38 to 39" in verified.triage_note
    shell = next(f for f in report.findings if f.rule_id == "py.subprocess-shell")
    assert shell.is_active and "Disputed" in shell.triage_note
    rejected = {f.title for f in report.findings if f.status == Status.UNVERIFIED}
    assert rejected == {"Global state everywhere", "Hard-coded admin bypass"}
    dismissed = [f for f in report.findings if f.status == Status.FALSE_POSITIVE]
    assert [f.rule_id for f in dismissed] == ["py.tls-verify-disabled"]


def test_env_files_and_secrets_never_reach_the_reviewer(vulnerable_dir: Path):
    reviewer = FakeReviewer()
    run_audit(load_directory(vulnerable_dir), reviewer=reviewer)
    context = reviewer.requests[0].context
    assert ".env" not in context.files
    report = run_audit(load_directory(vulnerable_dir), reviewer=FakeReviewer())
    assert report.llm.context_files and ".env" not in report.llm.context_files
    assert aws_key() not in context.text and groq_key() not in context.text


def test_summary_comes_from_the_lead_agent_and_drops_invented_ids(vulnerable_dir: Path):
    report = run_audit(load_directory(vulnerable_dir), reviewer=FakeReviewer())
    assert report.summary.generated_by == "llm"
    assert report.summary.strengths == ["Short, readable functions"]
    assert "F777" not in report.summary.remediation_plan[0].finding_ids


def test_provider_failure_degrades_to_static_results(vulnerable_dir: Path):
    error = RuntimeError(f"AuthenticationError: invalid api key {groq_key()}")
    report = run_audit(load_directory(vulnerable_dir), reviewer=FakeReviewer(fail_review=error))
    assert report.mode == "static"
    assert report.llm.error == "Fake rejected this API key. Check that it is complete and active."
    assert groq_key() not in report.llm.error
    assert {f.rule_id for f in report.findings} >= EXPECTED_STATIC_RULES


def test_summary_failure_falls_back_to_rules(vulnerable_dir: Path):
    report = run_audit(load_directory(vulnerable_dir), reviewer=FakeReviewer(fail_summary=True))
    assert report.mode == "hybrid" and report.summary.generated_by == "rules"


def test_report_round_trips_through_json(vulnerable_dir: Path):
    report = run_audit(load_directory(vulnerable_dir), reviewer=FakeReviewer())
    assert AuditReport.model_validate_json(render_json(report)) == report


@pytest.mark.parametrize("stage", ["static", "context", "agents", "grounding", "summary", "done"])
def test_progress_is_reported_for_every_stage(vulnerable_dir: Path, stage: str):
    stages: list[str] = []
    run_audit(load_directory(vulnerable_dir), reviewer=FakeReviewer(), progress=lambda s, _: stages.append(s))
    assert stage in stages
