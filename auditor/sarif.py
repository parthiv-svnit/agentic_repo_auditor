"""SARIF 2.1.0 export, the format GitHub code scanning (and most CI tools) ingest.

Uploading the file with ``github/codeql-action/upload-sarif`` shows findings
as annotations on pull requests and in the repository's Security tab.

* ``security-severity`` lets GitHub label results critical/high/medium/low;
* ``partialFingerprints`` keep a result's identity stable across commits so
  GitHub can track when it was introduced and when it was fixed;
* findings dismissed by triage are exported with a ``suppressions`` entry
  (visible, but not alerting); rejected LLM claims are never exported.
"""

from __future__ import annotations

from typing import Any

from auditor import __version__
from auditor.models import AuditReport, Category, Finding, Severity, Source, Status

SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFO_URI = "https://github.com/parthiv-svnit/agentic_repo_auditor"
LEVEL = {Severity.CRITICAL: "error", Severity.HIGH: "error", Severity.MEDIUM: "warning",
         Severity.LOW: "note", Severity.INFO: "note"}
# GitHub buckets: >= 9.0 critical, 7.0-8.9 high, 4.0-6.9 medium, 0.1-3.9 low
LLM_RULE_TEXT = {
    Category.SECURITY: "Security issue reported by the AppSec agent and verified against the source",
    Category.QUALITY: "Design issue reported by the architect agent and verified against the source",
}
SECURITY_SEVERITY = {Severity.CRITICAL: "9.5", Severity.HIGH: "8.0", Severity.MEDIUM: "5.5",
                     Severity.LOW: "3.0", Severity.INFO: "1.0"}


def _cwe_number(cwe: str | None) -> str | None:
    return cwe.split("-", 1)[1] if cwe and "-" in cwe else None


def _rule_properties(finding: Finding, cwe: str | None) -> dict[str, Any]:
    tags = [finding.category.value] + ([f"external/cwe/cwe-{int(cwe):03d}"] if cwe else [])
    properties: dict[str, Any] = {"tags": tags, "precision": "high" if finding.confidence == "high" else "medium"}
    if finding.category == Category.SECURITY:
        properties["security-severity"] = SECURITY_SEVERITY[finding.severity]
    return properties


def _rule_descriptor(finding: Finding) -> dict[str, Any]:
    cwe = _cwe_number(finding.cwe)
    generic = LLM_RULE_TEXT[finding.category] if finding.source == Source.LLM else None
    descriptor: dict[str, Any] = {
        "id": finding.rule_id,
        "name": "".join(part.capitalize() for part in finding.rule_id.replace("-", ".").split(".")),
        "shortDescription": {"text": generic or finding.title},
        "fullDescription": {"text": generic or finding.message},
        "help": {"text": generic or finding.recommendation or finding.message},
        "defaultConfiguration": {"level": LEVEL[finding.severity]},
        "properties": _rule_properties(finding, cwe),
    }
    if cwe:
        descriptor["helpUri"] = f"https://cwe.mitre.org/data/definitions/{cwe}.html"
    return descriptor


def _result(finding: Finding, rule_index: int) -> dict[str, Any]:
    region: dict[str, Any] = {"startLine": finding.line}
    if finding.end_line and finding.end_line >= finding.line:
        region["endLine"] = finding.end_line
    result: dict[str, Any] = {
        "ruleId": finding.rule_id,
        "ruleIndex": rule_index,
        "level": LEVEL[finding.severity],
        "message": {"text": f"{finding.title}: {finding.message}"},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": finding.file}, "region": region}}],
        "partialFingerprints": {"auditorFingerprint/v1": finding.fingerprint},
        "properties": {"id": finding.id, "source": finding.source.value, "severity": finding.severity.value,
                       "confidence": finding.confidence},
    }
    if finding.status == Status.FALSE_POSITIVE:
        result["suppressions"] = [{"kind": "external", "status": "accepted",
                                   "justification": finding.triage_note or "Dismissed by triage"}]
    return result


def to_sarif(report: AuditReport) -> dict[str, Any]:
    rules: list[dict[str, Any]] = []
    index: dict[str, int] = {}
    results = []
    for finding in report.findings:
        # Rejected claims are not findings; suppressed ones are left out like Bandit's `# nosec`,
        # so their code-scanning alerts close. Both stay visible in the JSON and Markdown reports.
        if finding.status in (Status.UNVERIFIED, Status.SUPPRESSED):
            continue
        if finding.rule_id not in index:
            index[finding.rule_id] = len(rules)
            rules.append(_rule_descriptor(finding))
        results.append(_result(finding, index[finding.rule_id]))
    return {
        "$schema": SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "AgenticRepo-Auditor", "semanticVersion": __version__,
                                "informationUri": INFO_URI, "rules": rules}},
            "results": results,
            "properties": {
                "mode": report.mode,
                "riskLevel": report.scorecard.risk_level,
                "securityScore": report.scorecard.security_score,
                "qualityScore": report.scorecard.quality_score,
            },
        }],
    }
