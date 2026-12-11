// Public report page: /r/<id> (shared reports and the sample report).

import { api, getMe } from "./api.js";
import { clear, h, icon } from "./dom.js";
import { initNav, renderUserSlot } from "./nav.js";
import { openTarget, renderReport } from "./report-view.js";

initNav();
getMe().then((me) => renderUserSlot(document.getElementById("user-slot"), me)).catch(() => {});

const view = document.getElementById("view");
const id = decodeURIComponent(location.pathname.split("/").filter(Boolean).pop() || "");

try {
  const data = await api(`/api/reports/${encodeURIComponent(id)}`);
  document.title = `${data.report.target} · Audit report · AgenticRepo-Auditor`;
  const banner = data.sample
    ? h("div", { class: "callout", style: { marginBottom: "20px" } }, icon("info"),
        h("span", {}, "This is a real audit of a deliberately vulnerable demo application, produced by the live pipeline (static rules + Groq-hosted agents). ",
          h("a", { href: "/app" }, "Run one on your own repository"), "."))
    : null;
  const report = renderReport(data.report, { reportId: data.id });
  clear(view).append(...[banner, report].filter(Boolean));
  const follow = () => openTarget(report, decodeURIComponent(location.hash.slice(1)));
  follow();
  window.addEventListener("hashchange", follow);
} catch (error) {
  clear(view).append(h("div", { class: "card gate" },
    h("div", { class: "gate-icon" }, icon("search")),
    h("h1", {}, "Report not found"),
    h("p", {}, error.status === 404 ? "This report does not exist, or its owner has not shared it." : error.message),
    h("a", { class: "btn btn-primary", href: "/r/sample" }, "View the sample report")));
}
