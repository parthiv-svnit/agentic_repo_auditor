// Renders an AuditReport (the JSON produced by the Python pipeline).
// Shared by the dashboard (/app) and public report links (/r/<id>).

import { clear, formatDate, githubMark, h, icon, plural, richText } from "./dom.js";

export const SEVERITIES = ["critical", "high", "medium", "low", "info"];
const TITLE = { critical: "Critical", high: "High", medium: "Medium", low: "Low", info: "Info" };
const GRADE_STATUS = { A: "good", B: "good", C: "medium", D: "high", F: "critical" };
const GRADE_WORD = { A: "Excellent", B: "Good", C: "Fair", D: "Poor", F: "Failing" };
const RISK = {
  critical: ["alert", "Critical", "An exploitable, high-impact issue is open"],
  high: ["alert", "High", "Serious security issues are open"],
  medium: ["alert", "Medium", "Moderate security issues are open"],
  low: ["info", "Low", "Only minor security findings"],
  none: ["shieldCheck", "Clear", "No open security findings"],
};
const STAGE_LABEL = { static: "Static analysis", context: "Context packing", agents: "Agent review",
                      grounding: "Grounding", summary: "Summary" };

function githubRepo(origin) {
  const match = /^github:([A-Za-z0-9-]+)\/([A-Za-z0-9._-]+)@([0-9a-f]{7,40})$/.exec(origin || "");
  return match ? { owner: match[1], repo: match[2], sha: match[3] } : null;
}

export function githubLink(origin) {
  const match = /^github:([A-Za-z0-9-]+)\/([A-Za-z0-9._-]+)@([0-9a-f]{7,40})$/.exec(origin || "");
  return match ? { url: `https://github.com/${match[1]}/${match[2]}/tree/${match[3]}`, label: `${match[1]}/${match[2]}@${match[3]}` } : null;
}

function cweLink(cwe) {
  const match = /^CWE-(\d{1,5})$/.exec(cwe || "");
  return match ? `https://cwe.mitre.org/data/definitions/${match[1]}.html` : null;
}

const pill = (severity, text = TITLE[severity]) => h("span", { class: `pill sev-${severity}` }, text);

// ---------------------------------------------------------------- header & KPIs

function header(report, reportId, actions) {
  const gh = githubLink(report.origin);
  const hybrid = report.mode === "hybrid";
  const exports = ["md", "json", "sarif"].map((format) => h("a", {
    class: "btn btn-sm", download: "", href: `/api/reports/${encodeURIComponent(reportId)}/export?format=${format}`,
    title: { md: "Markdown report", json: "Full structured data", sarif: "SARIF 2.1.0 for GitHub code scanning" }[format],
  }, icon("download"), format.toUpperCase()));
  return h("div", { class: "report-head" },
    h("div", {},
      h("h1", {}, report.target),
      h("div", { class: "report-meta" },
        h("span", { class: hybrid ? "chip chip-brand" : "chip" }, icon(hybrid ? "sparkles" : "scan"),
          hybrid ? "Static rules + AI agents" : "Static analysis only"),
        gh ? h("a", { class: "chip", href: gh.url, target: "_blank", rel: "noopener noreferrer" }, githubMark(), gh.label)
           : h("span", { class: "chip" }, icon("file"), report.origin),
        h("span", {}, `${plural(report.files_scanned, "file")} · ${plural(report.metrics.total_loc, "line")}`),
        h("span", { class: "faint" }, formatDate(report.generated_at)))),
    h("div", { class: "report-actions" }, actions || null, exports,
      h("button", { class: "btn btn-sm", type: "button", title: "Print or save as PDF", onclick: () => printReport() },
        icon("file"), "PDF")));
}

function meter(label, score) {
  return h("div", { class: "meter", role: "meter", "aria-valuemin": 0, "aria-valuemax": 100, "aria-valuenow": score,
                    "aria-label": `${label}: ${score} out of 100` }, h("span", { dataset: { width: score } }));
}

function scoreTile(label, score, grade, hero) {
  const status = GRADE_STATUS[grade] || "info";
  return h("div", { class: `card tile sev-${status}` },
    h("div", { class: "tile-label" }, label, pill(status, `${grade} · ${GRADE_WORD[grade] || ""}`)),
    h("div", { class: hero ? "hero-figure" : "tile-value" }, h("span", { dataset: { count: score } }, String(score)),
      h("small", {}, "/100")),
    meter(label, score));
}

function riskTile(card) {
  const [iconName, word, note] = RISK[card.risk_level] || RISK.none;
  const status = card.risk_level === "none" ? "good" : card.risk_level;
  return h("div", { class: `card tile sev-${status}` },
    h("div", { class: "tile-label" }, "Risk level"),
    h("div", { class: "risk-badge" }, icon(iconName), word),
    h("div", { class: "tile-sub" }, note));
}

function findingsTile(report) {
  const counts = report.scorecard.counts;
  const total = SEVERITIES.reduce((sum, s) => sum + (counts[s] || 0), 0);
  const parts = SEVERITIES.filter((s) => counts[s]);
  const bar = h("div", { class: "segbar", role: "img",
                         "aria-label": SEVERITIES.map((s) => `${counts[s] || 0} ${s}`).join(", ") },
    parts.length ? parts.map((s) => h("span", { class: `sev-${s}`, style: { flexGrow: String(counts[s]) },
                                                 title: `${TITLE[s]}: ${counts[s]}` }))
                 : h("span", { class: "empty" }));
  return h("div", { class: "card tile" },
    h("div", { class: "tile-label" }, "Open findings"),
    h("div", { class: "tile-value" }, h("span", { dataset: { count: total } }, total.toLocaleString())),
    bar,
    h("div", { class: "legend" }, SEVERITIES.map((s) => h("span", {}, h("i", { class: `dot sev-${s}` }), TITLE[s],
                                                          h("b", {}, String(counts[s] || 0))))));
}

function kpis(report) {
  const card = report.scorecard;
  return h("div", { class: "kpis" },
    scoreTile("Security score", card.security_score, card.security_grade, true),
    riskTile(card),
    scoreTile("Quality score", card.quality_score, card.quality_grade, false),
    findingsTile(report));
}

// ---------------------------------------------------------------- comparison with the previous audit

function delta(label, change) {
  const diff = change.after - change.before;
  const sign = diff > 0 ? "+" : "";
  return h("span", { class: `delta ${diff > 0 ? "up" : diff < 0 ? "down" : ""}` },
    `${label} ${change.before} → ${change.after}`, diff ? ` (${sign}${diff})` : "");
}

function comparisonCard(comparison, root) {
  const fixed = comparison.fixed;
  return h("section", { class: "card card-pad compare-card" },
    h("div", { class: "compare-head" },
      h("h2", {}, icon("history"), "Since your previous audit"),
      h("a", { class: "faint", href: `#/audit/${comparison.previous_id}` }, `of ${formatDate(comparison.previous_at)}`)),
    h("div", { class: "compare-stats" },
      h("button", { class: "stat-chip new", type: "button", disabled: !comparison.new.length,
                    onclick: () => comparison.new[0] && focusFinding(root, comparison.new[0]) },
        h("strong", {}, String(comparison.new.length)), " new"),
      h("span", { class: "stat-chip fixed" }, h("strong", {}, String(fixed.length)), " fixed"),
      h("span", { class: "stat-chip" }, h("strong", {}, String(comparison.unchanged)), " unchanged"),
      delta("Security", comparison.security), delta("Quality", comparison.quality)),
    fixed.length ? h("details", { class: "disclosure" }, h("summary", {}, `Show what was fixed (${fixed.length})`),
      h("ul", { class: "fixed-list" }, fixed.map((f) => h("li", {}, pill(f.severity),
        h("span", {}, richText(f.title)), h("span", { class: "finding-loc" }, `${f.file}:${f.line}`))))) : null,
    h("p", { class: "hint" }, "Compared by fingerprint (rule, file and code), so moved code is not counted as new. "
      + "Only deterministic findings are compared, because AI findings vary between runs."));
}

// ---------------------------------------------------------------- summary

function focusFinding(root, id) {
  const tabButton = root.querySelector('[data-tab="findings"]');
  if (tabButton) tabButton.click();
  let target = root.querySelector(`details.finding[data-id="${CSS.escape(id)}"]`);
  if (target && target.classList.contains("hidden")) {
    root.querySelector("[data-reset-filters]")?.click();
    target = root.querySelector(`details.finding[data-id="${CSS.escape(id)}"]`);
  }
  if (!target) return;
  target.open = true;
  target.scrollIntoView({ behavior: "smooth", block: "center" });
  target.classList.remove("flash");
  void target.offsetWidth; // restart the highlight animation
  target.classList.add("flash");
}

function summaryCard(report, root) {
  const summary = report.summary;
  const plan = summary.remediation_plan.length
    ? h("ol", { class: "plan" }, [...summary.remediation_plan].sort((a, b) => a.priority - b.priority).map((step) =>
        h("li", {}, h("span", {}, richText(step.action), step.finding_ids.map((id) =>
          h("button", { class: "ref", type: "button", title: `Show ${id}`, onclick: () => focusFinding(root, id) }, id))))))
    : h("p", { class: "muted" }, "Nothing to remediate.");
  return h("section", { class: "card summary-card", "aria-labelledby": "summary-title" },
    h("div", { class: "byline" }, icon(summary.generated_by === "llm" ? "sparkles" : "scan"),
      summary.generated_by === "llm" ? "Written by the audit-lead agent, from verified findings only"
                                     : "Generated deterministically from the findings"),
    h("h2", { id: "summary-title" }, summary.headline),
    h("p", {}, richText(summary.overview)),
    h("div", { class: "summary-cols" },
      h("div", {}, h("h3", { class: "section-title" }, "Remediation plan"), plan),
      summary.strengths.length ? h("div", {}, h("h3", { class: "section-title" }, "Strengths"),
        h("ul", { class: "strengths" }, summary.strengths.map((text) => h("li", {}, icon("check"), h("span", {}, richText(text))))))
        : null));
}

// ---------------------------------------------------------------- findings

function issueUrl(gh, f) {
  const lines = [
    `**${TITLE[f.severity]}** · \`${f.rule_id}\`${f.cwe ? ` · ${f.cwe}` : ""}`,
    "", `Location: https://github.com/${gh.owner}/${gh.repo}/blob/${gh.sha}/${f.file}#L${f.line}`,
    "", f.message, "", f.evidence ? `\`\`\`\n${f.evidence}\n\`\`\`` : "",
    f.recommendation ? `**Recommendation:** ${f.recommendation}` : "",
    "", "_Found by AgenticRepo-Auditor._",
  ];
  const params = new URLSearchParams({ title: `[${TITLE[f.severity]}] ${f.title} (${f.file}:${f.line})`,
                                       body: lines.join("\n").slice(0, 6000) });
  return `https://github.com/${gh.owner}/${gh.repo}/issues/new?${params}`;
}

function sourceLinks(f, gh) {
  if (!gh) return null;
  const path = f.file.split("/").map(encodeURIComponent).join("/");
  return h("div", { class: "meta-row" },
    h("a", { class: "btn btn-sm", href: `https://github.com/${gh.owner}/${gh.repo}/blob/${gh.sha}/${path}#L${f.line}`,
             target: "_blank", rel: "noopener noreferrer" }, githubMark(), "View on GitHub"),
    h("a", { class: "btn btn-sm", href: issueUrl(gh, f), target: "_blank", rel: "noopener noreferrer" },
      icon("plus"), "Open issue"));
}

function findingBody(f, gh) {
  const cwe = cweLink(f.cwe);
  return h("div", { class: "finding-body" },
    h("div", { class: "meta-row" },
      h("span", { class: "chip mono" }, f.rule_id),
      cwe ? h("a", { class: "chip", href: cwe, target: "_blank", rel: "noopener noreferrer" }, f.cwe, icon("external")) : null,
      h("span", { class: "chip" }, `Confidence: ${f.confidence}`),
      h("span", { class: f.source === "llm" ? "chip chip-brand" : "chip" }, icon(f.source === "llm" ? "sparkles" : "scan"),
        f.source === "llm" ? "Reported by an agent, verified in source" : "Deterministic rule")),
    h("p", {}, richText(f.message)),
    f.evidence ? h("div", {}, h("h4", {}, "Evidence"), h("pre", { class: "code" }, h("code", {}, f.evidence))) : null,
    f.recommendation ? h("div", {}, h("h4", {}, "Recommendation"), h("p", {}, richText(f.recommendation))) : null,
    f.fix ? h("div", {}, h("h4", {}, "Suggested fix"), h("pre", { class: "code fix" }, h("code", {}, f.fix))) : null,
    f.triage_note ? h("div", { class: "callout" }, icon(f.triage_note.startsWith("Disputed") ? "alert" : "info"),
                      h("span", {}, h("strong", {}, "Triage: "), f.triage_note)) : null,
    sourceLinks(f, gh));
}

function findingElement(f, gh, isNew) {
  const el = h("details", { class: `finding sev-${f.severity}`, dataset: { id: f.id } },
    h("summary", {},
      pill(f.severity),
      h("div", {}, h("div", { class: "finding-title" }, `${f.id} · `, richText(f.title)),
        h("div", { class: "finding-loc" }, `${f.file}:${f.line}`)),
      h("div", { class: "finding-badges" },
        isNew ? h("span", { class: "chip chip-new" }, "New") : null,
        f.source === "llm" ? h("span", { class: "chip chip-brand" }, icon("sparkles"), "AI") : h("span", { class: "chip" }, "Rule"),
        f.cwe ? h("span", { class: "chip" }, f.cwe) : null)));
  el.addEventListener("toggle", () => { // build details lazily: big repos have hundreds of findings
    if (el.open && !el.querySelector(".finding-body")) el.append(findingBody(f, gh));
  });
  return el;
}

function findingsPanel(report, newIds) {
  const gh = githubRepo(report.origin);
  const active = report.findings.filter((f) => f.status === "open");
  const suppressedCount = report.findings.filter((f) => f.status === "suppressed").length;
  const suppressedNote = suppressedCount ? h("p", { class: "faint" }, `${suppressedCount} finding(s) suppressed by `
    + "auditor: ignore comments are listed in the Audit trail tab.") : null;
  if (!active.length) {
    return h("div", {}, h("div", { class: "callout callout-ok" }, icon("shieldCheck"), "No open findings."), suppressedNote);
  }
  const counts = Object.fromEntries(SEVERITIES.map((s) => [s, active.filter((f) => f.severity === s).length]));
  const state = { severities: new Set(SEVERITIES), category: "all", source: "all", query: "" };
  const items = active.map((f) => ({ f, el: findingElement(f, gh, newIds.has(f.id)),
                                     text: `${f.id} ${f.title} ${f.file} ${f.rule_id} ${f.cwe || ""}`.toLowerCase() }));
  const list = h("div", { class: "findings" }, items.map((i) => i.el));
  const empty = h("div", { class: "empty hidden" }, "No findings match these filters.");
  const status = h("span", { class: "faint", "aria-live": "polite" });

  function apply() {
    let shown = 0;
    for (const { f, el, text } of items) {
      const visible = state.severities.has(f.severity) && (state.category === "all" || f.category === state.category)
        && (state.source === "all" || f.source === state.source) && (!state.query || text.includes(state.query));
      el.classList.toggle("hidden", !visible);
      shown += visible ? 1 : 0;
    }
    empty.classList.toggle("hidden", shown > 0);
    status.textContent = `${shown} of ${active.length} shown`;
  }

  const chips = SEVERITIES.filter((s) => counts[s]).map((s) => {
    const chip = h("button", { class: "chip chip-btn", type: "button", "aria-pressed": "true" },
      h("i", { class: `dot sev-${s}` }), `${TITLE[s]} ${counts[s]}`);
    chip.addEventListener("click", () => {
      const on = chip.getAttribute("aria-pressed") !== "true";
      chip.setAttribute("aria-pressed", String(on));
      if (on) state.severities.add(s); else state.severities.delete(s);
      apply();
    });
    return chip;
  });
  const category = h("select", { class: "input", "aria-label": "Category" },
    h("option", { value: "all" }, "All categories"), h("option", { value: "security" }, "Security"),
    h("option", { value: "quality" }, "Quality"));
  const source = h("select", { class: "input", "aria-label": "Source" },
    h("option", { value: "all" }, "Rules + AI"), h("option", { value: "static" }, "Rules only"),
    h("option", { value: "llm" }, "AI only"));
  const search = h("input", { class: "input search", type: "search", placeholder: "Search title, file, rule or CWE",
                              "aria-label": "Search findings" });
  category.addEventListener("change", () => { state.category = category.value; apply(); });
  source.addEventListener("change", () => { state.source = source.value; apply(); });
  search.addEventListener("input", () => { state.query = search.value.trim().toLowerCase(); apply(); });
  const reset = h("button", { class: "hidden", type: "button", dataset: { resetFilters: "" }, onclick: () => {
    state.severities = new Set(SEVERITIES); state.category = "all"; state.source = "all"; state.query = "";
    chips.forEach((c) => c.setAttribute("aria-pressed", "true"));
    category.value = "all"; source.value = "all"; search.value = ""; apply();
  } });
  apply();
  return h("div", {}, h("div", { class: "filters" }, chips, category, source, search, status, reset), list, empty,
    suppressedNote);
}

// ---------------------------------------------------------------- audit trail & metrics

function tile(label, value, sub) {
  return h("div", { class: "card tile" }, h("div", { class: "tile-label" }, label),
    h("div", { class: "tile-value" }, value), sub ? h("div", { class: "tile-sub" }, sub) : null);
}

function table(headers, rows, numeric = []) {
  if (!rows.length) return h("p", { class: "faint" }, "None.");
  return h("div", { class: "table-wrap" }, h("table", { class: "data" },
    h("thead", {}, h("tr", {}, headers.map((name, i) => h("th", { class: numeric.includes(i) ? "num" : null, scope: "col" }, name)))),
    h("tbody", {}, rows.map((row) => h("tr", {}, row.map((cell, i) =>
      h("td", { class: numeric.includes(i) ? "num" : (typeof cell === "object" && cell?.mono ? "mono" : null) },
        typeof cell === "object" && cell !== null && "mono" in cell ? cell.mono : cell)))))));
}

function bars(entries, format) {
  const max = Math.max(...entries.map(([, v]) => v), 0) || 1;
  return h("div", { class: "bars" }, entries.map(([label, value]) =>
    h("div", { class: "bar-row" }, h("span", {}, label),
      h("div", { class: "bar-track" },
        h("span", { style: { width: `${Math.max(0.5, (value / max) * 82)}%` }, title: `${label}: ${format(value)}` }),
        h("b", {}, format(value))))));
}

function trailPanel(report) {
  const info = report.llm;
  const findings = report.findings;
  const parts = [];
  if (!info) {
    parts.push(h("div", { class: "callout" }, icon("info"),
      "This audit ran the deterministic rules only, so there is no AI trail. Turn on AI review to add agent triage and grounding."));
  } else if (info.error) {
    parts.push(h("div", { class: "callout callout-warn" }, icon("alert"), `The AI stage failed, so this report contains static results only: ${info.error}`));
  } else {
    parts.push(
      h("div", { class: "row faint" }, icon("bot"), `${info.provider} · `, h("code", { class: "inline" }, info.model)),
      h("div", { class: "trail-grid" },
        tile("Code sent to agents", `~${info.context_tokens.toLocaleString()}`, "tokens, secrets redacted first"),
        tile("Files in context", `${info.files_in_context}/${info.files_total}`, "ranked by risk"),
        tile("Agent claims verified", `${info.claims_verified}/${info.claims_total}`,
          `${info.claims_rejected} rejected · ${info.claims_duplicate} duplicates merged`),
        tile("Static findings triaged", String(info.triaged), `${info.dismissed} dismissed · ${info.disputed} disputed`)));
    if (info.context_files?.length) {
      parts.push(h("details", { class: "disclosure" }, h("summary", {}, `Files the agents read (${info.context_files.length})`),
        h("div", {}, h("ul", { class: "file-list" }, info.context_files.map((f) => h("li", {}, f))))));
    }
  }
  const disputed = findings.filter((f) => f.status === "open" && (f.triage_note || "").startsWith("Disputed"));
  const dismissed = findings.filter((f) => f.status === "false_positive");
  const rejected = findings.filter((f) => f.status === "unverified");
  if (info && !info.error) {
    parts.push(
      h("h3", { class: "section-title" }, `Disputed by the AI, kept open for human review (${disputed.length})`),
      table(["ID", "Finding", "Location", "Agent's argument"], disputed.map((f) => [f.id, f.title, { mono: `${f.file}:${f.line}` },
        f.triage_note.replace(/^Disputed by the triage agent \((.*)\)\. Kept open.*$/s, "$1")])),
      h("h3", { class: "section-title" }, `Dismissed as false positives (${dismissed.length})`),
      table(["ID", "Finding", "Location", "Rationale"], dismissed.map((f) => [f.id, f.title, { mono: `${f.file}:${f.line}` }, f.triage_note || ""])),
      h("h3", { class: "section-title" }, `Rejected agent claims (${rejected.length})`),
      h("p", { class: "faint" }, "Claims whose quoted evidence was not found in the code. They never reach scores, the summary or SARIF."),
      table(["Claim", "Cited location", "Reason", "Quoted evidence"], rejected.map((f) => [f.title, { mono: `${f.file}:${f.line}` },
        f.triage_note || "", { mono: f.evidence || "-" }])));
  }
  const suppressed = findings.filter((f) => f.status === "suppressed");
  if (suppressed.length) {
    parts.push(
      h("h3", { class: "section-title" }, `Suppressed in source (${suppressed.length})`),
      h("p", { class: "faint" }, "Marked with an auditor: ignore comment in the code. Shown here so the repository cannot "
        + "hide problems from you; excluded from scores and SARIF. Critical findings cannot be suppressed."),
      table(["ID", "Finding", "Location", "Comment"], suppressed.map((f) => [f.id, f.title, { mono: `${f.file}:${f.line}` },
        { mono: (f.triage_note || "").replace(/^Suppressed in source: /, "") }])));
  }
  if (report.timings.length) {
    parts.push(h("h3", { class: "section-title" }, "Time per stage"),
      bars(report.timings.map((t) => [STAGE_LABEL[t.stage] || t.stage, t.seconds]),
        (v) => (v < 1 ? `${Math.round(v * 1000)} ms` : `${v.toFixed(1)} s`)));
  }
  return h("div", {}, parts);
}

function metricsPanel(report) {
  const m = report.metrics;
  const languages = Object.entries(m.languages);
  const skipped = Object.entries(report.skipped || {}).sort((a, b) => b[1] - a[1]);
  return h("div", {},
    h("div", { class: "trail-grid" },
      tile("Source lines", m.total_sloc.toLocaleString(), `${m.total_loc.toLocaleString()} physical lines`),
      tile("Python functions", m.python_functions.toLocaleString(), "measured with the AST"),
      tile("Average complexity", String(m.avg_complexity), "McCabe, per function"),
      tile("Languages", String(languages.length), languages.slice(0, 3).map(([l]) => l).join(", "))),
    h("h3", { class: "section-title" }, "Most complex functions"),
    table(["Function", "Location", "Complexity", "Lines", "Nesting"],
      m.hotspots.slice(0, 12).map((f) => [{ mono: f.name }, { mono: `${f.file}:${f.line}` }, f.complexity, f.length, f.max_nesting]),
      [2, 3, 4]),
    h("h3", { class: "section-title" }, "Files by language"),
    languages.length ? bars(languages.slice(0, 10), (v) => v.toLocaleString()) : h("p", { class: "faint" }, "None."),
    skipped.length ? h("div", {}, h("h3", { class: "section-title" }, "Skipped during ingest"),
      table(["Reason", "Files"], skipped.map(([reason, n]) => [reason.replaceAll("_", " "), n]), [1])) : null);
}

function tabbed(report, newIds) {
  const active = report.findings.filter((f) => f.status === "open").length;
  const panels = { findings: () => findingsPanel(report, newIds), trail: () => trailPanel(report),
                   metrics: () => metricsPanel(report) };
  const labels = { findings: `Findings (${active})`, trail: "Audit trail", metrics: "Metrics" };
  const icons = { findings: "alert", trail: "search", metrics: "chart" };
  const body = h("div", { role: "tabpanel" });
  const rendered = {};
  const buttons = Object.keys(panels).map((key) => h("button", {
    class: "tab", type: "button", role: "tab", "aria-selected": "false", dataset: { tab: key },
    onclick: () => select(key) }, icon(icons[key]), labels[key]));
  function select(key) {
    buttons.forEach((b) => b.setAttribute("aria-selected", String(b.dataset.tab === key)));
    rendered[key] = rendered[key] || panels[key]();
    clear(body).append(rendered[key]);
  }
  select("findings");
  return h("section", {}, h("div", { class: "tabs subtabs", role: "tablist" }, buttons), body);
}

// Deep links for shared reports: #F002 opens a finding, #trail / #metrics open a tab.
export function openTarget(root, target) {
  if (!target) return;
  const tab = root.querySelector(`[data-tab="${CSS.escape(target)}"]`);
  if (tab) { tab.click(); tab.scrollIntoView({ block: "start" }); return; }
  if (/^[FL]\d{3}$/.test(target)) focusFinding(root, target);
}

function printReport() {
  // Closed <details> do not print: open every finding (building lazy bodies) first.
  document.querySelector('[data-tab="findings"]')?.click();
  document.querySelector("[data-reset-filters]")?.click();
  document.querySelectorAll("details.finding").forEach((el) => { el.open = true; });
  setTimeout(() => window.print(), 50);
}

const reduceMotion = () => window.matchMedia("(prefers-reduced-motion: reduce)").matches;

function animate(root) {
  // Meters fill and numbers count up once the report is on screen.
  requestAnimationFrame(() => {
    root.querySelectorAll(".meter > span[data-width]").forEach((bar) => { bar.style.width = `${bar.dataset.width}%`; });
    root.querySelector(".segbar")?.classList.add("grown");
    if (reduceMotion()) return;
    root.querySelectorAll("[data-count]").forEach((el) => {
      const target = Number(el.dataset.count);
      const start = performance.now();
      const step = (now) => {
        const t = Math.min(1, (now - start) / 900);
        el.textContent = Math.round(target * (1 - (1 - t) ** 3)).toLocaleString();
        if (t < 1) requestAnimationFrame(step);
      };
      requestAnimationFrame(step);
    });
  });
}

export function renderReport(report, { reportId, actions, comparison } = {}) {
  const root = h("div", { class: "report" });
  root.append(header(report, reportId, actions), kpis(report));
  if (comparison) root.append(comparisonCard(comparison, root));
  if (report.llm?.error) {
    root.append(h("div", { class: "callout callout-warn" }, icon("alert"),
      `AI review was unavailable for this run, so only static results are shown. ${report.llm.error}`));
  }
  root.append(summaryCard(report, root), tabbed(report, new Set(comparison?.new || [])));
  animate(root);
  return root;
}
