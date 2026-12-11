// Tiny DOM helpers. Everything rendered from data goes through h(), which
// only ever creates text nodes for strings - never innerHTML - so report
// content (file names, code, LLM output) cannot inject markup.

const SVG_NS = "http://www.w3.org/2000/svg";

function append(el, children) {
  for (const child of children.flat(Infinity)) {
    if (child === null || child === undefined || child === false) continue;
    el.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
}

export function h(tag, attrs = {}, ...children) {
  const el = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs || {})) {
    if (value === null || value === undefined || value === false) continue;
    if (key === "class") el.className = value;
    else if (key === "dataset") Object.assign(el.dataset, value);
    else if (key === "style") Object.assign(el.style, value); // CSSOM: allowed by the CSP
    else if (key.startsWith("on") && typeof value === "function") el.addEventListener(key.slice(2), value);
    else el.setAttribute(key, value === true ? "" : String(value));
  }
  append(el, children);
  return el;
}

export function s(tag, attrs = {}, ...children) {
  const el = document.createElementNS(SVG_NS, tag);
  for (const [key, value] of Object.entries(attrs || {})) el.setAttribute(key, String(value));
  append(el, children);
  return el;
}

export function clear(el) {
  while (el.firstChild) el.firstChild.remove();
  return el;
}

// Stroke icons (24x24). Strings are path data; arrays are [tag, attrs].
const ICONS = {
  shield: ["M12 3l8 3v6c0 4.5-3.4 8.3-8 9-4.6-.7-8-4.5-8-9V6l8-3z"],
  shieldCheck: ["M12 3l8 3v6c0 4.5-3.4 8.3-8 9-4.6-.7-8-4.5-8-9V6l8-3z", "M9 12l2 2 4-4"],
  check: ["M5 12.5l4.5 4.5L19 7.5"],
  x: ["M6 6l12 12", "M18 6L6 18"],
  alert: ["M12 3.5l9 16H3l9-16z", "M12 10v4", "M12 17h.01"],
  info: [["circle", { cx: 12, cy: 12, r: 9 }], "M12 11v5", "M12 8h.01"],
  arrowRight: ["M5 12h14", "M13 6l6 6-6 6"],
  copy: [["rect", { x: 9, y: 9, width: 11, height: 11, rx: 2 }], "M5 15V5a1 1 0 011-1h9"],
  download: ["M12 4v11", "M7 10l5 5 5-5", "M5 20h14"],
  link: ["M10 14a4 4 0 005.7 0l3-3a4 4 0 00-5.7-5.7l-1 1", "M14 10a4 4 0 00-5.7 0l-3 3a4 4 0 005.7 5.7l1-1"],
  trash: ["M4 7h16", "M9 7V4h6v3", "M6 7l1 13h10l1-13"],
  clock: [["circle", { cx: 12, cy: 12, r: 9 }], "M12 7v5l3 2"],
  external: ["M14 4h6v6", "M20 4l-9 9", "M18 14v5H5V6h5"],
  loader: ["M12 3a9 9 0 109 9"],
  upload: ["M12 20V9", "M7 14l5-5 5 5", "M5 4h14"],
  scan: ["M4 8V5a1 1 0 011-1h3", "M16 4h3a1 1 0 011 1v3", "M20 16v3a1 1 0 01-1 1h-3", "M8 20H5a1 1 0 01-1-1v-3", "M7 12h10"],
  box: ["M12 3l8 4.5v9L12 21l-8-4.5v-9L12 3z", "M4 7.5l8 4.5 8-4.5", "M12 12v9"],
  bot: [["rect", { x: 4, y: 8, width: 16, height: 12, rx: 3 }], "M12 4v4", "M9 13v2", "M15 13v2"],
  search: [["circle", { cx: 11, cy: 11, r: 7 }], "M20 20l-4-4"],
  chart: ["M4 20V11", "M10 20V5", "M16 20v-6", "M21 20H3"],
  terminal: ["M5 7l5 5-5 5", "M12 17h7"],
  globe: [["circle", { cx: 12, cy: 12, r: 9 }], "M3 12h18", "M12 3c2.5 2.6 3.8 5.6 3.8 9s-1.3 6.4-3.8 9", "M12 3C9.5 5.6 8.2 8.6 8.2 12s1.3 6.4 3.8 9"],
  branch: [["circle", { cx: 6, cy: 6, r: 2.5 }], ["circle", { cx: 6, cy: 18, r: 2.5 }], ["circle", { cx: 18, cy: 8, r: 2.5 }], "M6 8.5v7", "M18 10.5c0 4-4 4-10 6.5"],
  sparkles: ["M12 3l1.8 4.7L18.5 9.5l-4.7 1.8L12 16l-1.8-4.7L5.5 9.5l4.7-1.8z", "M19 15l.8 2 2 .8-2 .8-.8 2-.8-2-2-.8 2-.8z"],
  lock: [["rect", { x: 5, y: 11, width: 14, height: 10, rx: 2 }], "M8 11V7a4 4 0 018 0v4"],
  history: ["M3 12a9 9 0 103-6.7L3 8", "M3 3v5h5", "M12 7v5l4 2"],
  plus: ["M12 5v14", "M5 12h14"],
  logout: ["M15 4h4v16h-4", "M10 17l5-5-5-5", "M15 12H3"],
  file: ["M14 3H6v18h12V7z", "M14 3v4h4"],
  eye: ["M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z", ["circle", { cx: 12, cy: 12, r: 3 }]],
  zap: ["M13 2L4 14h7l-1 8 9-12h-7z"],
  server: [["rect", { x: 3, y: 4, width: 18, height: 7, rx: 2 }], ["rect", { x: 3, y: 13, width: 18, height: 7, rx: 2 }], "M7 7.5h.01", "M7 16.5h.01"],
};

export function icon(name, extraClass = "") {
  const spec = ICONS[name] || ICONS.info;
  const attrs = { viewBox: "0 0 24 24", fill: "none", stroke: "currentColor", "stroke-width": 1.8,
                  "stroke-linecap": "round", "stroke-linejoin": "round", "aria-hidden": "true", focusable: "false" };
  attrs.class = extraClass ? `icon ${extraClass}` : "icon";
  return s("svg", attrs, spec.map((part) => (typeof part === "string" ? s("path", { d: part }) : s(part[0], part[1]))));
}

// Replace <i data-icon="name"></i> placeholders in static HTML with SVG icons.
export function hydrateIcons(root = document) {
  for (const el of root.querySelectorAll("[data-icon]")) {
    const svg = el.dataset.icon === "github" ? githubMark() : icon(el.dataset.icon);
    el.replaceWith(svg);
  }
}

export function githubMark() {
  return s("svg", { viewBox: "0 0 16 16", fill: "currentColor", "aria-hidden": "true", focusable: "false", class: "icon" },
    s("path", { d: "M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27.68 0 1.36.09 2 .27 1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.013 8.013 0 0016 8c0-4.42-3.58-8-8-8z" }));
}

// Render `inline code` spans in plain text without using innerHTML.
export function richText(text) {
  const parts = String(text ?? "").split(/(`[^`]+`)/g);
  return parts.map((part) => (part.startsWith("`") && part.endsWith("`") && part.length > 2
    ? h("code", { class: "inline" }, part.slice(1, -1)) : part));
}

export function plural(n, word, pluralWord = `${word}s`) {
  return `${n.toLocaleString()} ${n === 1 ? word : pluralWord}`;
}

export function formatDate(iso) {
  if (!iso) return "";
  const date = new Date(iso);
  return date.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

export function timeAgo(iso) {
  if (!iso) return "";
  const seconds = Math.round((Date.now() - new Date(iso).getTime()) / 1000);
  if (seconds < 60) return "just now";
  const units = [["minute", 60], ["hour", 3600], ["day", 86400], ["week", 604800]];
  let label = "";
  for (const [unit, size] of units) if (seconds >= size) label = plural(Math.floor(seconds / size), unit);
  return `${label} ago`;
}

let toastTimer;
export function toast(message) {
  let el = document.querySelector(".toast");
  if (!el) { el = h("div", { class: "toast", role: "status", "aria-live": "polite" }); document.body.append(el); }
  el.textContent = message;
  el.classList.add("show");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.remove("show"), 2200);
}

export async function copyText(text) {
  try { await navigator.clipboard.writeText(text); toast("Copied to clipboard"); }
  catch { toast("Copy failed - select and copy manually"); }
}
