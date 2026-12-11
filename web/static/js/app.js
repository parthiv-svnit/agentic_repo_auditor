// Dashboard: hash-routed single page (#/new, #/audit/<id>, #/history).

import { api, ApiError, getMe } from "./api.js";
import { clear, copyText, formatDate, githubMark, h, icon, timeAgo, toast } from "./dom.js";
import { aiPicker } from "./ai-picker.js";
import { forgetKey, maskKey, savedKeys } from "./keys.js";
import { avatar, initNav, loginUrl, renderUserSlot } from "./nav.js";
import { renderReport } from "./report-view.js";

const view = document.getElementById("view");
let me = { user: null, quota: null, features: {} };
let providers = null;
let cleanup = () => {};
const BASE_TITLE = document.title;

async function loadProviders() {
  providers ??= (await api("/api/providers")).providers;
  return providers;
}

const STAGES = [
  ["queue", "Queued", "Waiting for a free worker"],
  ["fetch", "Fetch source", "Select and download source files"],
  ["static", "Static analysis", "46 deterministic rules"],
  ["context", "Context packing", "Rank by risk, fit the budget, redact secrets"],
  ["agents", "Agent review", "Architect + AppSec lead"],
  ["grounding", "Grounding", "Verify every claim against the source"],
  ["summary", "Summary", "Audit lead writes the report"],
];
const EXAMPLES = [
  ["OWASP PyGoat", "https://github.com/adeyosemanputra/pygoat"],
  ["pallets/flask", "https://github.com/pallets/flask"],
  ["psf/requests", "https://github.com/psf/requests"],
];

function show(...nodes) {
  clear(view).append(...nodes);
  window.scrollTo({ top: 0 });
}

function spinner() { return icon("loader", "spin"); }

function loading(text = "Loading...") { return h("div", { class: "loading" }, spinner(), text); }

function errorBox(message) { return h("div", { class: "callout callout-error", role: "alert" }, icon("alert"), h("span", {}, message)); }

// ---------------------------------------------------------------- header

function renderUser() {
  renderUserSlot(document.getElementById("user-slot"), me, { inApp: true });
}

function highlightNav(route) {
  document.querySelectorAll("[data-route]").forEach((a) => {
    if (a.dataset.route === route) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current");
  });
}

// ---------------------------------------------------------------- account

const METHOD_LABEL = { github: "GitHub account", password: "Email account", guest: "Guest account" };

function passwordForm() {
  const current = h("input", { class: "input", type: "password", id: "current-password", autocomplete: "current-password", required: true });
  const fresh = h("input", { class: "input", type: "password", id: "new-password", autocomplete: "new-password", required: true, minlength: 8 });
  const status = h("div", { role: "status" });
  const submit = h("button", { class: "btn btn-primary", type: "submit" }, "Change password");
  const form = h("form", { class: "form-stack", novalidate: true },
    h("div", { class: "field" }, h("label", { for: "current-password" }, "Current password"), current),
    h("div", { class: "field" }, h("label", { for: "new-password" }, "New password"), fresh,
      h("span", { class: "hint" }, "At least 8 characters. Your other devices will be signed out.")),
    status, h("div", {}, submit));
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    submit.disabled = true;
    try {
      await api("/api/account/password", { method: "POST", json: { current_password: current.value, new_password: fresh.value } });
      current.value = ""; fresh.value = "";
      status.replaceChildren(h("div", { class: "callout callout-ok" }, icon("check"), "Password changed. Other sessions were signed out."));
    } catch (error) {
      status.replaceChildren(errorBox(error.message));
    }
    submit.disabled = false;
  });
  return form;
}

function savedKeysSection() {
  const list = h("ul", { class: "key-list" });
  const render = () => {
    const keys = Object.entries(savedKeys());
    list.replaceChildren(...(keys.length ? keys.map(([provider, key]) => h("li", {},
      h("span", {}, h("strong", {}, PROVIDER_NAMES[provider] || provider), " ", h("code", { class: "inline" }, maskKey(key))),
      h("button", { class: "btn btn-sm btn-ghost", type: "button", onclick: () => { forgetKey(provider); render(); toast("Key forgotten"); } },
        "Forget"))) : [h("li", { class: "faint" }, "No keys are saved on this device.")]));
  };
  render();
  return h("section", { class: "card card-pad" },
    h("h2", { class: "section-title first" }, "API keys on this device"),
    h("p", { class: "muted" }, "Keys you chose to remember are stored only in this browser and sent only with the audits ",
      "that use them. They are never saved on our server."),
    list);
}

function renderAccount() {
  highlightNav("account");
  const user = me.user;
  const quota = me.quota || {};
  const profile = h("section", { class: "card card-pad account-profile" },
    avatar(user, 64),
    h("div", {},
      h("h2", {}, user.name),
      h("div", { class: "row faint" }, h("span", { class: "chip" }, METHOD_LABEL[user.provider] || user.provider),
        user.email ? h("span", {}, user.email) : null),
      user.created_at ? h("p", { class: "hint" }, `Member since ${formatDate(user.created_at)}`) : null));
  const usage = h("section", { class: "card card-pad" },
    h("h2", { class: "section-title first" }, "Today's usage"),
    h("div", { class: "quota" },
      h("div", { class: "quota-row" }, h("span", {}, "Audits left today"), h("strong", {}, `${quota.audits_left ?? 0} / ${quota.audits_per_day ?? 0}`)),
      me.features.server_ai ? h("div", { class: "quota-row" }, h("span", {}, "AI audits on the shared key"),
        h("strong", {}, `${quota.ai_audits_left ?? 0} / ${quota.ai_audits_per_day ?? 0}`)) : null),
    h("p", { class: "hint" }, "Limits reset on a rolling 24-hour window. Audits with your own Groq key do not use the shared AI allowance."));
  const sections = [profile, usage];
  if (user.provider === "guest") {
    sections.push(h("section", { class: "card card-pad" },
      h("h2", { class: "section-title first" }, "Keep your work"),
      h("p", { class: "muted" }, "Guest accounts are temporary: they end when you sign out or after a week. ",
        "Add an email and password to keep the audits you have already run."),
      h("a", { class: "btn btn-primary", href: loginUrl("/app#/account", "signup") }, "Save this account")));
  }
  if (user.provider === "password") {
    sections.push(h("section", { class: "card card-pad" }, h("h2", { class: "section-title first" }, "Password"), passwordForm()));
  }
  sections.push(savedKeysSection());
  const remove = h("button", { class: "btn btn-danger", type: "button" }, icon("trash"), "Delete account");
  remove.addEventListener("click", async () => {
    if (!window.confirm("Delete your account and every audit you have run? This cannot be undone.")) return;
    remove.disabled = true;
    try { await api("/api/account", { method: "DELETE" }); location.href = "/"; }
    catch (error) { toast(error.message); remove.disabled = false; }
  });
  sections.push(h("section", { class: "card card-pad danger-zone" },
    h("h2", { class: "section-title first" }, "Delete account"),
    h("p", { class: "muted" }, "Removes your account, sessions and all audits, including shared report links."),
    h("div", {}, remove)));
  show(h("div", { class: "page-head" }, h("div", {}, h("h1", {}, "Account"), h("p", {}, "Your profile, usage and security settings."))),
    h("div", { class: "account-grid" }, sections));
}

// ---------------------------------------------------------------- new audit

async function renderNew(query) {
  highlightNav("new");
  const features = me.features;
  const quota = me.quota || {};
  let mode = "github";
  let file = null;
  const picker = aiPicker({ providers: await loadProviders(), quota });

  const url = h("input", { class: "input mono", type: "url", id: "repo-url", placeholder: "https://github.com/owner/repository",
                           autocomplete: "off", spellcheck: "false", required: true });
  const examples = h("div", { class: "examples" }, h("span", { class: "hint" }, "Try:"),
    EXAMPLES.map(([label, value]) => h("button", { class: "chip chip-btn", type: "button", onclick: () => { url.value = value; url.focus(); } }, label)));
  const githubPanel = h("div", { class: "field" }, h("label", { for: "repo-url" }, "Public GitHub repository"), url, examples);

  const fileInput = h("input", { type: "file", accept: ".zip,application/zip", class: "sr-only", id: "zip-file" });
  const fileLabel = h("span", {}, "Drop a .zip of your project here, or click to choose");
  const dropzone = h("label", { class: "dropzone", for: "zip-file" }, icon("upload"), fileLabel,
    h("span", { class: "hint" }, `Up to ${features.max_upload_mb || 20} MB · read in memory, never extracted to disk`));
  const pick = (chosen) => {
    file = chosen || null;
    fileLabel.textContent = file ? `${file.name} · ${(file.size / 1e6).toFixed(1)} MB` : "Drop a .zip of your project here, or click to choose";
  };
  fileInput.addEventListener("change", () => pick(fileInput.files[0]));
  dropzone.addEventListener("dragover", (e) => { e.preventDefault(); dropzone.classList.add("drag"); });
  dropzone.addEventListener("dragleave", () => dropzone.classList.remove("drag"));
  dropzone.addEventListener("drop", (e) => { e.preventDefault(); dropzone.classList.remove("drag"); pick(e.dataTransfer.files[0]); });
  const uploadPanel = h("div", { class: "field hidden" }, h("span", { class: "label" }, "Project archive"), dropzone, fileInput);

  const tabButtons = [["github", "GitHub repo", "github"], ["upload", "Upload .zip", "upload"]].map(([key, label, iconName]) =>
    h("button", { class: "tab", type: "button", role: "tab", "aria-selected": String(key === mode), onclick: () => {
      mode = key;
      tabButtons.forEach((b) => b.setAttribute("aria-selected", String(b.dataset.key === key)));
      githubPanel.classList.toggle("hidden", key !== "github");
      uploadPanel.classList.toggle("hidden", key !== "upload");
    }, dataset: { key } }, iconName === "github" ? githubMark() : icon(iconName), label));

  const aiToggle = h("input", { type: "checkbox", checked: true, id: "ai-toggle" });
  aiToggle.addEventListener("change", () => picker.element.classList.toggle("hidden", !aiToggle.checked));
  const submit = h("button", { class: "btn btn-primary btn-lg", type: "submit" }, "Start audit", icon("arrowRight"));
  const errorSlot = h("div");

  const form = h("form", { class: "card card-pad form-stack", novalidate: true },
    h("div", { class: "tabs", role: "tablist", "aria-label": "Source" }, tabButtons),
    githubPanel, uploadPanel,
    h("div", { class: "divider" }),
    h("div", { class: "row" },
      h("label", { class: "switch", for: "ai-toggle" }, aiToggle, h("span", { class: "track" }),
        h("span", {}, h("strong", {}, "AI agent review"), h("span", { class: "hint", style: { display: "block" } },
          "Triage, logic-flaw hunting and grounding. Takes 1-3 minutes on free tiers.")))),
    picker.element,
    errorSlot,
    h("div", { class: "row" }, submit));

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    clear(errorSlot);
    submit.disabled = true;
    submit.replaceChildren(spinner(), "Starting...");
    try {
      const ai = aiToggle.checked;
      const choice = ai ? picker.value() : { provider: "groq" };
      let result;
      if (mode === "github") {
        if (!url.value.trim()) throw new ApiError(400, "Enter a GitHub repository URL.");
        result = await api("/api/audits", { method: "POST", json: { github_url: url.value.trim(), ai, ...choice } });
      } else {
        if (!file) throw new ApiError(400, "Choose a .zip file first.");
        const headers = { "Content-Type": "application/zip", "X-Filename": encodeURIComponent(file.name),
                          "X-Provider": choice.provider };
        if (choice.api_key) headers["X-Api-Key"] = choice.api_key;
        if (choice.model) headers["X-Model"] = choice.model;
        result = await api(`/api/audits/upload?ai=${ai}`, { method: "POST", body: file, headers });
      }
      if (ai) picker.persist();
      location.hash = `#/audit/${result.id}`;
    } catch (error) {
      errorSlot.append(errorBox(error.message));
      submit.disabled = false;
      submit.replaceChildren("Start audit", icon("arrowRight"));
    }
  });

  const side = h("aside", { class: "card card-pad" },
    h("h2", { class: "section-title", style: { marginTop: "0" } }, "What happens next"),
    h("ul", { class: "side-list" },
      h("li", {}, icon("download"), "Only auditable source files are fetched, even from very large repositories."),
      h("li", {}, icon("scan"), "46 static rules scan every file in seconds."),
      h("li", {}, icon("bot"), "Agents review the riskiest code; secrets are redacted before anything is sent."),
      h("li", {}, icon("search"), "Every AI claim is checked against the source before it is reported.")),
    h("div", { class: "quota" },
      h("div", { class: "quota-row" }, h("span", {}, "Audits left today"), h("strong", {}, `${quota.audits_left ?? 0} / ${quota.audits_per_day ?? 0}`)),
      features.server_ai ? h("div", { class: "quota-row" }, h("span", {}, "AI audits on shared key"),
        h("strong", {}, `${quota.ai_audits_left ?? 0} / ${quota.ai_audits_per_day ?? 0}`)) : null));

  show(h("div", { class: "page-head" }, h("div", {}, h("h1", {}, "New audit"),
         h("p", {}, "Point it at a public repository or upload a project archive."))),
       h("div", { class: "new-audit" }, form, side));
  const prefill = query.get("url");
  if (prefill && /^https:\/\/github\.com\//.test(prefill)) url.value = prefill;
  url.focus();
}

// ---------------------------------------------------------------- live progress

function stageItem([key, title, note]) {
  return h("li", { class: "stage", dataset: { stage: key } },
    h("span", { class: "ico" }, h("span", {})), h("div", {}, h("strong", {}, title), h("small", {}, note)), h("span", {}));
}

function setStageState(li, state) {
  li.classList.remove("active", "done", "skipped", "failed");
  if (state) li.classList.add(state);
  const ico = li.querySelector(".ico");
  ico.replaceChildren(state === "active" ? spinner() : state === "done" ? icon("check") : state === "failed" ? icon("x") : h("span", {}));
}

function showProgress(audit) {
  const items = STAGES.map(stageItem);
  const log = h("div", { class: "log", role: "log", "aria-label": "Audit log" });
  const elapsed = h("span", { class: "elapsed" }, "0:00");
  const bar = h("span", {});
  const progressBar = h("div", { class: "progress-bar", role: "progressbar", "aria-valuemin": 0, "aria-valuemax": 100,
                                 "aria-label": "Audit progress" }, bar);
  const cancel = h("button", { class: "btn btn-sm btn-danger", type: "button" }, icon("x"), "Cancel");
  cancel.addEventListener("click", async () => {
    cancel.disabled = true;
    cancel.replaceChildren(spinner(), "Cancelling...");
    await api(`/api/audits/${encodeURIComponent(audit.id)}/cancel`, { method: "POST" }).catch((error) => toast(error.message));
  });
  const shortTarget = audit.target.replace(/^https:\/\/github\.com\//, "");
  const footer = h("div");
  const reached = new Set();
  let current = -1;
  const started = Date.now();

  const tick = setInterval(() => {
    const seconds = Math.floor((Date.now() - started) / 1000);
    elapsed.textContent = `${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, "0")}`;
  }, 1000);

  function advance(stage) {
    const index = STAGES.findIndex(([key]) => key === stage);
    if (index === -1 || index < current) return;
    current = index;
    reached.add(stage);
    const percent = Math.round(((index + 0.5) / STAGES.length) * 100);
    bar.style.width = `${percent}%`;
    progressBar.setAttribute("aria-valuenow", String(percent));
    document.title = `${STAGES[index][1]}... · ${shortTarget}`;
    items.forEach((li, i) => setStageState(li, i < index ? (reached.has(STAGES[i][0]) || i < 2 ? "done" : "skipped") : i === index ? "active" : null));
  }

  function finish(status, message) {
    clearInterval(tick);
    cancel.remove();
    progressBar.classList.add(status === "done" ? "complete" : "stopped");
    bar.style.width = "100%";
    document.title = `${status === "done" ? "✓ Done" : status === "cancelled" ? "Cancelled" : "✕ Failed"} · ${shortTarget}`;
    items.forEach((li, i) => {
      if (status === "done") setStageState(li, reached.has(STAGES[i][0]) || i <= 2 ? "done" : "skipped");
      else if (i === current) setStageState(li, "failed");
    });
    if (status === "done") {
      footer.replaceChildren(h("div", { class: "callout callout-ok" }, icon("check"), "Audit complete. Opening the report..."));
      setTimeout(() => renderAudit(audit.id), 700);
    } else {
      const note = status === "cancelled" ? h("div", { class: "callout" }, icon("info"), "Audit cancelled.")
                                          : errorBox(message || "The audit failed.");
      footer.replaceChildren(note, h("div", { class: "row", style: { marginTop: "14px" } },
        retryButton(audit), h("a", { class: "btn", href: "#/new" }, "New audit")));
    }
  }

  show(h("div", { class: "page-head" }, h("div", {},
         h("h1", {}, "Auditing ", shortTarget),
         h("p", {}, audit.ai ? `Static rules, then AI agents (${PROVIDER_NAMES[audit.provider] || "Groq"}) with grounding.`
                             : "Static analysis only."))),
       h("div", { class: "progress-wrap" },
         h("div", { class: "card card-pad" }, h("ol", { class: "stages" }, items), footer),
         h("div", { class: "card" }, h("div", { class: "card-head" }, h("h2", {}, "Live log"),
           h("div", { class: "row" }, elapsed, cancel)), log)));
  view.prepend(progressBar);

  const source = new EventSource(`/api/audits/${encodeURIComponent(audit.id)}/events`);
  source.addEventListener("open", () => { clear(log); reached.clear(); current = -1; }); // server replays from the start
  source.addEventListener("message", (event) => {
    const data = JSON.parse(event.data);
    if (data.type === "progress") {
      advance(data.stage === "done" ? "summary" : data.stage);
      log.append(h("div", { class: "log-line" }, h("span", { class: "t" }, `${data.elapsed.toFixed(1)}s`),
        h("span", { class: "s" }, data.stage), h("span", {}, data.message)));
      log.scrollTop = log.scrollHeight;
    } else if (data.type === "end") {
      source.close();
      finish(data.status, data.message);
    }
  });
  cleanup = () => { source.close(); clearInterval(tick); document.title = BASE_TITLE; };
}

function retryButton(audit) {
  if (audit.source !== "github") return null;
  return h("a", { class: "btn btn-primary", href: `#/new?url=${encodeURIComponent(audit.target)}` }, icon("history"), "Run again");
}

// ---------------------------------------------------------------- finished audit

function ownerActions(audit) {
  const shareUrl = `${location.origin}/r/${audit.id}`;
  const copy = h("button", { class: `btn btn-sm${audit.public ? "" : " hidden"}`, type: "button", onclick: () => copyText(shareUrl) }, icon("copy"), "Copy link");
  const share = h("button", { class: "btn btn-sm", type: "button", "aria-pressed": String(audit.public) });
  const label = () => share.replaceChildren(icon("link"), audit.public ? "Public link on" : "Share");
  label();
  share.addEventListener("click", async () => {
    share.disabled = true;
    try {
      const result = await api(`/api/audits/${audit.id}`, { method: "PATCH", json: { public: !audit.public } });
      audit.public = result.public;
      share.setAttribute("aria-pressed", String(audit.public));
      copy.classList.toggle("hidden", !audit.public);
      badge.classList.toggle("hidden", !audit.public);
      label();
      if (audit.public) copyText(shareUrl); else toast("Report is private again");
    } catch (error) { toast(error.message); }
    share.disabled = false;
  });
  const badgeMarkdown = `[![security](${location.origin}/api/reports/${audit.id}/badge.svg)](${shareUrl})`;
  const badge = h("button", { class: `btn btn-sm${audit.public ? "" : " hidden"}`, type: "button",
                              title: "Copy a Markdown badge for your README", onclick: () => copyText(badgeMarkdown) },
    icon("shieldCheck"), "Badge");
  const remove = h("button", { class: "btn btn-sm btn-danger", type: "button", title: "Delete this audit", onclick: async () => {
    if (!window.confirm("Delete this audit permanently?")) return;
    await api(`/api/audits/${audit.id}`, { method: "DELETE" }).then(() => { toast("Audit deleted"); location.hash = "#/history"; })
      .catch((error) => toast(error.message));
  } }, icon("trash"), h("span", { class: "sr-only" }, "Delete"));
  const rerun = audit.source === "github"
    ? h("a", { class: "btn btn-sm", href: `#/new?url=${encodeURIComponent(audit.target)}`, title: "Audit this repository again" },
        icon("history"), "Run again") : null;
  return [rerun, share, copy, badge, remove];
}

async function renderAudit(id) {
  highlightNav("");
  show(loading("Loading audit..."));
  let audit;
  try {
    audit = await api(`/api/audits/${encodeURIComponent(id)}`);
  } catch (error) {
    show(errorBox(error.status === 404 ? "This audit does not exist or belongs to another account." : error.message));
    return;
  }
  if (audit.status === "done") {
    show(renderReport(audit.report, { reportId: audit.id, actions: ownerActions(audit), comparison: audit.comparison }));
  } else if (audit.status === "failed" || audit.status === "cancelled") {
    show(h("div", { class: "page-head" }, h("div", {}, h("h1", {}, audit.target), h("p", {}, `Started ${formatDate(audit.created_at)}`))),
      audit.status === "cancelled" ? h("div", { class: "callout" }, icon("info"), "This audit was cancelled.")
                                   : errorBox(audit.error || "The audit failed."),
      h("div", { class: "row", style: { marginTop: "16px" } }, retryButton(audit), h("a", { class: "btn", href: "#/new" }, "New audit")));
  } else {
    showProgress(audit);
  }
}

// ---------------------------------------------------------------- history

const PROVIDER_NAMES = { groq: "Groq", gemini: "Gemini", openrouter: "OpenRouter", openai: "OpenAI", anthropic: "Claude" };

function statusBadge(audit) {
  if (audit.status === "done") {
    const level = audit.risk_level || "none";
    return h("span", { class: `pill sev-${level === "none" ? "good" : level}` }, level === "none" ? "Clear" : level);
  }
  if (audit.status === "failed") return h("span", { class: "chip" }, icon("x"), "Failed");
  if (audit.status === "cancelled") return h("span", { class: "chip" }, "Cancelled");
  return h("span", { class: "chip chip-brand" }, spinner(), audit.status === "queued" ? "Queued" : "Running");
}

function historyItem(audit) {
  const mode = audit.ai ? `AI · ${PROVIDER_NAMES[audit.provider] || "Groq"}` : "static only";
  return h("a", { class: "card history-item", href: `#/audit/${audit.id}`,
                  dataset: { status: audit.status, search: audit.target.toLowerCase() } },
    h("div", {},
      h("div", { class: "target" }, audit.target.replace(/^https:\/\/github\.com\//, "")),
      h("div", { class: "when" }, `${timeAgo(audit.created_at)} · ${mode} · ${audit.source}`, audit.public ? " · shared" : "")),
    statusBadge(audit),
    h("div", { class: "score-mini" }, audit.status === "done"
      ? [h("div", {}, "Security ", h("strong", {}, String(audit.security_score))),
         h("div", {}, "Quality ", h("strong", {}, String(audit.quality_score)))]
      : null),
    icon("arrowRight"));
}

function skeletonRows(count) {
  return h("div", { class: "history" }, Array.from({ length: count }, () => h("div", { class: "card skeleton-row" },
    h("span", { class: "skeleton w-40" }), h("span", { class: "skeleton w-20" }))));
}

async function renderHistory() {
  highlightNav("history");
  show(h("div", { class: "page-head" }, h("div", {}, h("h1", {}, "Your audits"))), skeletonRows(4));
  let data;
  try { data = await api("/api/audits"); } catch (error) { show(errorBox(error.message)); return; }
  const head = h("div", { class: "page-head" },
    h("div", {}, h("h1", {}, "Your audits"), h("p", {}, `${data.quota.audits_left} of ${data.quota.audits_per_day} audits left today`)),
    h("a", { class: "btn btn-primary", href: "#/new" }, icon("plus"), "New audit"));
  if (!data.audits.length) {
    show(head, h("div", { class: "card empty" }, icon("history"), h("p", {}, "No audits yet."),
      h("a", { class: "btn btn-primary", href: "#/new" }, "Run your first audit")));
    return;
  }
  const items = data.audits.map(historyItem);
  const empty = h("p", { class: "empty hidden" }, "No audits match.");
  let status = "all";
  const search = h("input", { class: "input search", type: "search", placeholder: "Filter by repository or file name",
                              "aria-label": "Filter audits" });
  const apply = () => {
    const query = search.value.trim().toLowerCase();
    let shown = 0;
    for (const item of items) {
      const statusMatch = status === "all" || item.dataset.status === status
        || (status === "running" && ["queued", "running"].includes(item.dataset.status));
      const visible = statusMatch && (!query || item.dataset.search.includes(query));
      item.classList.toggle("hidden", !visible);
      shown += visible ? 1 : 0;
    }
    empty.classList.toggle("hidden", shown > 0);
  };
  const chips = [["all", "All"], ["done", "Finished"], ["running", "In progress"], ["failed", "Failed"]].map(([key, label]) =>
    h("button", { class: "chip chip-btn chip-choice", type: "button", "aria-pressed": String(key === "all"), onclick: (event) => {
      status = key;
      chips.forEach((c) => c.setAttribute("aria-pressed", String(c === event.currentTarget)));
      apply();
    } }, label));
  search.addEventListener("input", apply);
  show(head, h("div", { class: "filters" }, chips, search), h("div", { class: "history" }, items), empty);
}

// ---------------------------------------------------------------- router

async function route() {
  cleanup();
  cleanup = () => {};
  const [path, search = ""] = location.hash.slice(1).split("?");
  const [, page, id] = path.split("/");
  const query = new URLSearchParams(search);
  if (!me.user) { location.replace(loginUrl()); return; }
  if (page === "history") await renderHistory();
  else if (page === "account") renderAccount();
  else if (page === "audit" && id) await renderAudit(id);
  else await renderNew(query);
}

async function refreshMe() {
  try { me = await getMe(); } catch { me = { user: null, quota: null, features: {} }; }
  renderUser();
  document.getElementById("app-links").classList.toggle("hidden", !me.user);
}

window.addEventListener("hashchange", async () => {
  if (location.hash.startsWith("#/new") || location.hash.startsWith("#/account")) await refreshMe(); // fresh quotas
  route();
});
initNav();
await refreshMe();
route();
