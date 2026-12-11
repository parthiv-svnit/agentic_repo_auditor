import { getMe } from "./api.js";
import { copyText, h, hydrateIcons } from "./dom.js";
import { initNav, renderUserSlot } from "./nav.js";

hydrateIcons();
initNav();

// Scroll-reveal for sections (skipped entirely when motion is reduced).
const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
const revealables = document.querySelectorAll(".reveal");
if (reduceMotion || !("IntersectionObserver" in window)) {
  revealables.forEach((el) => el.classList.add("in"));
} else {
  const observer = new IntersectionObserver((entries) => {
    for (const entry of entries) {
      if (entry.isIntersecting) { entry.target.classList.add("in"); observer.unobserve(entry.target); }
    }
  }, { rootMargin: "0px 0px -8% 0px" });
  revealables.forEach((el) => observer.observe(el));
}

// Code tabs + copy.
const tabs = document.querySelectorAll("[data-code]");
tabs.forEach((tab) => tab.addEventListener("click", () => {
  tabs.forEach((t) => t.setAttribute("aria-selected", String(t === tab)));
  document.querySelectorAll("[data-panel]").forEach((p) => p.classList.toggle("hidden", p.dataset.panel !== tab.dataset.code));
}));
document.querySelector("[data-copy]")?.addEventListener("click", () => {
  const visible = document.querySelector("[data-panel]:not(.hidden)");
  const text = [...visible.textContent.split("\n")].filter((line) => !line.trim().startsWith("#")).join("\n").trim();
  copyText(text);
});

// Signed-in visitors see their account menu instead of "Sign in".
getMe().then((me) => { if (me.user) renderUserSlot(document.getElementById("user-slot"), me); }).catch(() => {});

// Terminal: replay the real sample audit, built from its report data.
function linesFrom(report) {
  const info = report.llm;
  const card = report.scorecard;
  const staticCount = report.findings.filter((f) => f.source === "static").length;
  const lines = [
    { cmd: `audit ${report.target} --ai` },
    { stage: "fetch", text: `${report.files_scanned} source files · ${report.metrics.total_loc.toLocaleString()} lines` },
    { stage: "static", text: `46 rules → ${staticCount} candidate issues` },
  ];
  if (info && !info.error) {
    lines.push(
      { stage: "context", text: `${info.files_in_context}/${info.files_total} files · ~${info.context_tokens.toLocaleString()} tokens · secrets redacted` },
      { stage: "agents", text: `architect + appsec lead · ${info.triaged} candidates triaged` },
      { stage: "grounding", text: `${info.claims_verified}/${info.claims_total} AI claims verified · ${info.claims_duplicate} duplicates merged` },
      { stage: "triage", text: `${info.dismissed} dismissed · ${info.disputed} disputed → kept for a human` },
    );
  }
  lines.push({ result: `risk ${card.risk_level.toUpperCase()} · security ${card.security_score}/100 (${card.security_grade}) · quality ${card.quality_score}/100 (${card.quality_grade})` });
  return lines;
}

function renderLine(line) {
  if (line.cmd) return h("div", { class: "term-line" }, h("span", { class: "term-cmd" }, line.cmd));
  if (line.result) return h("div", { class: "term-line term-result" }, h("span", { class: "term-ok" }, "✓ "), line.result);
  return h("div", { class: "term-line" }, h("span", { class: "term-stage" }, `[${line.stage}]`), h("span", {}, line.text));
}

async function replay() {
  const terminal = document.getElementById("terminal");
  if (!terminal) return;
  let lines;
  try {
    const data = await fetch("/api/reports/sample").then((r) => r.json());
    lines = linesFrom(data.report);
  } catch {
    lines = [{ cmd: "audit demo --ai" }, { stage: "static", text: "46 rules over every file" }, { result: "see the sample report" }];
  }
  const caret = h("span", { class: "caret", "aria-hidden": "true" });
  for (const [index, line] of lines.entries()) {
    const el = renderLine(line);
    terminal.append(el);
    await new Promise((resolve) => setTimeout(resolve, reduceMotion ? 0 : (index === 0 ? 250 : 520)));
    el.classList.add("show");
  }
  terminal.append(h("div", { class: "term-line show" },
    h("a", { href: "/r/sample", class: "term-stage" }, "open the full report →"), caret));
}
replay();
