"""Inline `auditor: ignore` suppressions: syntax, scope, trust boundary and every output."""

from __future__ import annotations

import json

from conftest import aws_key, make_repo

from auditor.cli import main
from auditor.compare import compare_reports
from auditor.models import Category, Finding, Severity, Source, Status
from auditor.pipeline import run_audit
from auditor.report import render_markdown
from auditor.sarif import to_sarif
from auditor.suppress import apply_suppressions


def finding(line: int, rule_id: str = "py.os-command", severity: Severity = Severity.HIGH,
            file: str = "app.py") -> Finding:
    return Finding(rule_id=rule_id, title="t", severity=severity, category=Category.SECURITY,
                   source=Source.STATIC, file=file, line=line, message="m")


def suppressed(source: str, *findings: Finding) -> list[Status]:
    apply_suppressions(findings, {"app.py": source})
    return [f.status for f in findings]


def test_same_line_comment_with_a_rule_list():
    item = finding(1)
    assert suppressed("os.system(cmd)  # auditor: ignore[py.os-command] trusted input", item) == [Status.SUPPRESSED]
    assert item.triage_note == "Suppressed in source: auditor: ignore[py.os-command] trusted input"


def test_bare_comment_covers_every_rule_and_wildcards_work():
    assert suppressed("x()  // auditor: ignore", finding(1, "js.eval")) == [Status.SUPPRESSED]
    assert suppressed("x()  # auditor: ignore[py.*]", finding(1, "py.ssti")) == [Status.SUPPRESSED]
    mixed_case = "x()  # AUDITOR: IGNORE[secret.*, py.eval-exec]"
    assert suppressed(mixed_case, finding(1, "py.eval-exec")) == [Status.SUPPRESSED]


def test_other_rules_on_the_line_stay_open():
    assert suppressed("x()  # auditor: ignore[py.weak-hash]", finding(1, "py.os-command")) == [Status.OPEN]


def test_a_comment_line_covers_the_next_line_but_code_lines_do_not():
    source = "# auditor: ignore[py.os-command]\nos.system(a)\nos.system(b)  # auditor: ignore\nos.system(c)\n"
    assert suppressed(source, finding(2), finding(4)) == [Status.SUPPRESSED, Status.OPEN]


def test_critical_findings_cannot_be_suppressed():
    assert suppressed("key = 'x'  # auditor: ignore", finding(1, "secret.aws-access-key", Severity.CRITICAL)) \
        == [Status.OPEN]


def test_justification_never_includes_the_code_before_the_comment():
    item = finding(1, "secret.hardcoded-credential", Severity.HIGH)
    suppressed("password = 'hunter2-real'  # auditor: ignore fixture", item)
    assert "hunter2" not in item.triage_note


def test_pipeline_excludes_suppressed_findings_from_scores_sarif_and_the_gate(tmp_path):
    code = "import os\nos.system(cmd)  # auditor: ignore[py.os-command] reviewed\n"
    report = run_audit(make_repo({"app.py": code}))
    hit = next(f for f in report.findings if f.rule_id == "py.os-command")
    assert hit.status == Status.SUPPRESSED and report.scorecard.security_score == 100
    assert not report.findings_at_or_above(Severity.LOW)
    assert all(r["ruleId"] != "py.os-command" for r in to_sarif(report)["runs"][0]["results"])
    assert "Suppressed in source" in render_markdown(report)

    strict = run_audit(make_repo({"app.py": code}), honor_suppressions=False)
    assert next(f for f in strict.findings if f.rule_id == "py.os-command").status == Status.OPEN


def test_cli_gate_respects_and_can_ignore_suppressions(tmp_path, capsys):
    (tmp_path / "app.py").write_text("import os\nos.system(cmd)  # auditor: ignore\n", encoding="utf-8")
    assert main(["scan", str(tmp_path), "--fail-on", "high", "-q", "--format", "json"]) == 0
    assert json.loads(capsys.readouterr().out)["findings"][0]["status"] == "suppressed"
    assert main(["scan", str(tmp_path), "--fail-on", "high", "-q", "--format", "json", "--no-suppress"]) == 1


def test_suppressing_a_finding_does_not_count_as_fixing_it():
    before = run_audit(make_repo({"app.py": "import os\nos.system(cmd)\n"}))
    after = run_audit(make_repo({"app.py": "import os\nos.system(cmd)  # auditor: ignore\n"}))
    assert compare_reports(after, before)["fixed"] == []


def test_a_real_critical_secret_stays_open_despite_a_comment():
    report = run_audit(make_repo({"config.py": f"AWS = '{aws_key()}'  # auditor: ignore\n"}))
    secret = next(f for f in report.findings if f.rule_id == "secret.aws-access-key")
    assert secret.severity == Severity.CRITICAL and secret.status == Status.OPEN
