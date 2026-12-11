"""What changed between two audits of the same code: new, fixed and unchanged findings.

Findings are matched by fingerprint (rule + file + normalised evidence), which is
deliberately independent of line numbers: adding code above a finding does not
make it "new". Only deterministic findings are compared, because agent findings
can vary between runs and would show up as noise.
"""

from __future__ import annotations

from auditor.models import AuditReport, Finding, Source, Status


def _static_open(report: AuditReport) -> dict[str, Finding]:
    return {f.fingerprint: f for f in report.active_findings if f.source == Source.STATIC}


def _suppressed(report: AuditReport) -> set[str]:
    return {f.fingerprint for f in report.findings if f.status == Status.SUPPRESSED}


def compare_reports(current: AuditReport, previous: AuditReport) -> dict:
    now, before = _static_open(current), _static_open(previous)
    new = [now[key] for key in now.keys() - before.keys()]
    # A finding silenced with `auditor: ignore` is still in the code, so it is not "fixed".
    fixed = [before[key] for key in before.keys() - now.keys() - _suppressed(current)]
    order = lambda f: (-f.severity.rank, f.file, f.line)  # noqa: E731 - tiny local sort key
    return {
        "new": [f.id for f in sorted(new, key=order)],
        "fixed": [{"title": f.title, "severity": f.severity.value, "file": f.file, "line": f.line}
                  for f in sorted(fixed, key=order)],
        "unchanged": len(now.keys() & before.keys()),
        "security": {"before": previous.scorecard.security_score, "after": current.scorecard.security_score},
        "quality": {"before": previous.scorecard.quality_score, "after": current.scorecard.quality_score},
    }
