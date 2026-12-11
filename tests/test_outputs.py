"""Markdown, SARIF, history and CLI behaviour."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from test_pipeline import FakeReviewer

from auditor.cli import main
from auditor.history import list_reports, load_report, save_report
from auditor.ingest import load_directory
from auditor.models import AuditReport, Status
from auditor.pipeline import run_audit
from auditor.report import render_markdown
from auditor.sarif import to_sarif


@pytest.fixture
def report(vulnerable_dir: Path) -> AuditReport:
    return run_audit(load_directory(vulnerable_dir), reviewer=FakeReviewer())


def test_markdown_has_all_sections(report: AuditReport):
    text = render_markdown(report)
    for heading in ("# Audit report: project", "## Remediation plan", "## Findings",
                    "## Dismissed by triage", "## Rejected agent claims"):
        assert heading in text
    assert "Hard-coded admin bypass" in text.split("## Rejected agent claims")[1]


def test_sarif_is_well_formed(report: AuditReport):
    sarif = to_sarif(report)
    json.dumps(sarif)  # serialisable
    run = sarif["runs"][0]
    rules = run["tool"]["driver"]["rules"]
    assert sarif["version"] == "2.1.0"
    for result in run["results"]:
        assert rules[result["ruleIndex"]]["id"] == result["ruleId"]
        assert result["level"] in {"error", "warning", "note"}
        assert result["locations"][0]["physicalLocation"]["region"]["startLine"] >= 1
    security_rules = [r for r in rules if "security" in r["properties"]["tags"]]
    assert all("security-severity" in r["properties"] for r in security_rules)
    assert any("external/cwe/cwe-089" in r["properties"]["tags"] for r in rules)


def test_sarif_suppresses_dismissed_and_omits_rejected(report: AuditReport):
    results = to_sarif(report)["runs"][0]["results"]
    exported_ids = {r["properties"]["id"] for r in results}
    assert not any(f.id in exported_ids for f in report.findings if f.status == Status.UNVERIFIED)
    suppressed = [r for r in results if "suppressions" in r]
    assert [r["ruleId"] for r in suppressed] == ["py.tls-verify-disabled"]


def test_fingerprints_survive_line_shifts(report: AuditReport):
    finding = report.active_findings[0]
    assert finding.model_copy(update={"line": finding.line + 50}).fingerprint == finding.fingerprint


def test_history_round_trip(report: AuditReport, tmp_path: Path):
    path = save_report(report, tmp_path)
    assert list_reports(tmp_path) == [path]
    assert load_report(path, tmp_path) == report
    with pytest.raises(ValueError):
        load_report(tmp_path.parent / "elsewhere.json", tmp_path)


def test_cli_exit_codes_and_formats(vulnerable_dir: Path, tmp_path: Path):
    out = tmp_path / "audit.sarif"
    assert main(["scan", str(vulnerable_dir), "--format", "sarif", "-o", str(out), "-q"]) == 0
    assert json.loads(out.read_text(encoding="utf-8"))["version"] == "2.1.0"
    assert main(["scan", str(vulnerable_dir), "--fail-on", "high", "-q", "-o", str(tmp_path / "r.md")]) == 1
    assert main(["scan", str(tmp_path / "missing"), "-q"]) == 2


def test_cli_requires_a_key_for_llm_mode(vulnerable_dir: Path, monkeypatch: pytest.MonkeyPatch):
    pytest.importorskip("dotenv")
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    monkeypatch.setattr("dotenv.load_dotenv", lambda *a, **k: False)
    assert main(["scan", str(vulnerable_dir), "--llm", "-q"]) == 2
