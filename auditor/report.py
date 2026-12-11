"""Render an AuditReport as Markdown (for humans) or JSON (for machines)."""

from __future__ import annotations

from auditor.ingest import detect_language
from auditor.models import AuditReport, Finding, Severity, Source, Status

SEVERITY_BADGE = {
    Severity.CRITICAL: "🔴 Critical",
    Severity.HIGH: "🟠 High",
    Severity.MEDIUM: "🟡 Medium",
    Severity.LOW: "🔵 Low",
    Severity.INFO: "⚪ Info",
}
FENCE_LANGUAGE = {"dockerfile": "dockerfile", "yaml": "yaml", "shell": "bash", "dotenv": "bash"}


def _cell(text: str) -> str:
    """Make arbitrary text safe inside a Markdown table cell."""
    return " ".join(str(text).split()).replace("|", "\\|")


def _fence(code: str, language: str = "") -> str:
    ticks = "````" if "```" in code else "```"
    return f"{ticks}{language}\n{code.rstrip()}\n{ticks}"


def _language_of(path: str) -> str:
    language = detect_language(path) or ""
    return FENCE_LANGUAGE.get(language, language)


def _finding_block(finding: Finding) -> str:
    meta = [finding.rule_id, finding.cwe or "", "agent-reported, verified" if finding.source == Source.LLM
            else "static rule", f"confidence {finding.confidence}"]
    lines = [
        f"#### {finding.id} · {finding.title}",
        f"`{finding.file}:{finding.line}` · " + " · ".join(m for m in meta if m),
        "",
        finding.message,
    ]
    if finding.evidence:
        lines += ["", _fence(finding.evidence, _language_of(finding.file))]
    if finding.recommendation:
        lines += ["", f"**Recommendation:** {finding.recommendation}"]
    if finding.fix:
        lines += ["", "**Suggested fix:**", "", _fence(finding.fix, _language_of(finding.file))]
    if finding.triage_note:
        lines += ["", f"> **Triage:** {finding.triage_note}"]
    return "\n".join(lines)


def _overview_table(report: AuditReport) -> list[str]:
    counts = " · ".join(f"{report.scorecard.counts.get(s.value, 0)} {s.value}" for s in Severity)
    rows = [
        ("Target", f"`{report.target}` ({report.origin})"),
        ("Files analyzed", f"{report.files_scanned} files, {report.metrics.total_loc:,} lines"),
        ("Open findings", counts),
    ]
    if report.llm:
        info = report.llm
        rows.append(("LLM review", f"{info.provider} · `{info.model}`"))
        if info.error:
            rows.append(("LLM status", f"failed, static results only: {info.error}"))
        else:
            rows += [
                ("Context", f"{info.files_in_context}/{info.files_total} files, ~{info.context_tokens:,} tokens"),
                ("Grounding", f"{info.claims_verified}/{info.claims_total} agent claims verified, "
                              f"{info.claims_rejected} rejected, {info.claims_duplicate} duplicates"),
                ("Triage", f"{info.triaged} static findings reviewed, {info.dismissed} dismissed as false "
                           f"positives, {info.disputed} disputed (kept open for human review)"),
            ]
    return ["| | |", "|---|---|", *[f"| **{k}** | {_cell(v)} |" for k, v in rows]]


def _header(report: AuditReport) -> list[str]:
    card = report.scorecard
    mode = "hybrid static + LLM" if report.mode == "hybrid" else "static analysis only"
    return [
        f"# Audit report: {report.target}",
        "",
        f"> **Risk level: {card.risk_level.upper()}** · Security **{card.security_score}/100 "
        f"({card.security_grade})** · Quality **{card.quality_score}/100 ({card.quality_grade})** · "
        f"{mode} · {report.generated_at:%Y-%m-%d %H:%M} UTC",
        "",
        f"**{report.summary.headline}**",
        "",
        report.summary.overview,
        "",
        *_overview_table(report),
    ]


def _plan_section(report: AuditReport) -> list[str]:
    out = []
    if report.summary.strengths:
        out += ["", "## Strengths", "", *[f"- {s}" for s in report.summary.strengths]]
    if report.summary.remediation_plan:
        out += ["", "## Remediation plan", ""]
        for step in sorted(report.summary.remediation_plan, key=lambda s: s.priority):
            refs = f" ({', '.join(step.finding_ids)})" if step.finding_ids else ""
            out.append(f"{step.priority}. {step.action}{refs}")
    return out


def _findings_section(report: AuditReport) -> list[str]:
    active = report.active_findings
    out = ["", f"## Findings ({len(active)} open)"]
    for severity in Severity:
        group = [f for f in active if f.severity == severity]
        if group:
            out += ["", f"### {SEVERITY_BADGE[severity]} ({len(group)})", "",
                    "\n\n".join(_finding_block(f) for f in group)]
    return out if active else [*out, "", "No open findings."]


def _table(title: str, intro: str, header: list[str], rows: list[list[str]]) -> list[str]:
    if not rows:
        return []
    out = ["", f"## {title}", ""]
    if intro:
        out += [intro, ""]
    out += ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    return out + ["| " + " | ".join(row) + " |" for row in rows]


def _with_status(report: AuditReport, status: Status) -> list[Finding]:
    return [f for f in report.findings if f.status == status]


def _appendix(report: AuditReport) -> list[str]:
    hotspots = [[f"`{h.name}`", f"`{h.file}:{h.line}`", str(h.complexity), str(h.length), str(h.max_nesting)]
                for h in report.metrics.hotspots[:10]]
    dismissed = [[f.id, _cell(f.title), f"`{f.file}:{f.line}`", _cell(f.triage_note or "")]
                 for f in _with_status(report, Status.FALSE_POSITIVE)]
    rejected = [[_cell(f.title), f"`{_cell(f.file)}:{f.line}`", _cell(f.triage_note or "")]
                for f in _with_status(report, Status.UNVERIFIED)]
    suppressed = [[f.id, _cell(f.title), f"`{f.file}:{f.line}`",
                   _cell((f.triage_note or "").removeprefix("Suppressed in source: "))]
                  for f in _with_status(report, Status.SUPPRESSED)]
    return (
        _table("Complexity hotspots", "", ["Function", "Location", "Complexity", "Lines", "Nesting"], hotspots)
        + _table("Dismissed by triage", "", ["ID", "Finding", "Location", "Rationale"], dismissed)
        + _table("Suppressed in source",
                 "Marked with an `auditor: ignore` comment, so excluded from scores and the CI gate. "
                 "Critical findings cannot be suppressed.", ["ID", "Finding", "Location", "Comment"], suppressed)
        + _table("Rejected agent claims (failed grounding)",
                 "Reported by an agent but not found in the source code, so excluded from scores and the summary.",
                 ["Claim", "Cited location", "Reason"], rejected)
    )


def render_markdown(report: AuditReport) -> str:
    footer = ["", "---", "", f"*Generated by AgenticRepo-Auditor v{report.tool_version}. Static rules cover "
              "every file; agent findings are reported only when their quoted evidence is found in the source.*", ""]
    sections = _header(report) + _plan_section(report) + _findings_section(report) + _appendix(report) + footer
    return "\n".join(sections)


def render_json(report: AuditReport) -> str:
    return report.model_dump_json(indent=2)
