// Shared header behaviour: mobile menu toggle and the signed-in account menu.

import { api } from "./api.js";
import { githubMark, h, icon } from "./dom.js";

const METHOD = { github: "GitHub", password: "Email", guest: "Guest" };

export function safeNext(value, fallback = "/app") {
  // Only same-site paths: "/x" yes, "//evil.com" or "https://evil.com" no (open-redirect guard).
  return typeof value === "string" && value.startsWith("/") && !value.startsWith("//") && !value.includes("\\")
    ? value : fallback;
}

export function loginUrl(next = location.pathname + location.search + location.hash, mode) {
  const params = new URLSearchParams({ next: safeNext(next) });
  if (mode) params.set("mode", mode);
  return `/login?${params}`;
}

export function avatar(user, size = 28) {
  if (user.avatar_url) {
    return h("img", { class: "avatar", src: user.avatar_url, alt: "", width: size, height: size, referrerpolicy: "no-referrer" });
  }
  return h("span", { class: "avatar avatar-fallback", "aria-hidden": "true" }, (user.name || "?").slice(0, 1).toUpperCase());
}

function accountMenu(user, { inApp }) {
  const link = (href, iconName, label) => h("a", { href, role: "menuitem", class: "menu-item" }, icon(iconName), label);
  const menu = h("div", { class: "menu", role: "menu", hidden: true },
    h("div", { class: "menu-head" }, h("strong", {}, user.name),
      h("span", { class: "faint" }, user.email || `${METHOD[user.provider] || user.provider} account`)),
    link(inApp ? "#/new" : "/app#/new", "plus", "New audit"),
    link(inApp ? "#/history" : "/app#/history", "history", "Your audits"),
    link(inApp ? "#/account" : "/app#/account", "lock", "Account"),
    h("button", { type: "button", role: "menuitem", class: "menu-item", onclick: async () => {
      if (user.provider === "guest" && !window.confirm(
        "Signing out ends this guest account and its audits. Save it with an email first to keep them. Sign out anyway?")) return;
      await api("/auth/logout", { method: "POST" }).catch(() => {});
      location.href = "/";
    } }, icon("logout"), "Sign out"));
  const button = h("button", { type: "button", class: "user-button", "aria-haspopup": "menu", "aria-expanded": "false" },
    avatar(user), h("span", { class: "user-name" }, user.name), h("span", { class: "chev", "aria-hidden": "true" }, "▾"));
  const close = () => { menu.hidden = true; button.setAttribute("aria-expanded", "false"); };
  button.addEventListener("click", (event) => {
    event.stopPropagation();
    const open = menu.hidden;
    menu.hidden = !open;
    button.setAttribute("aria-expanded", String(open));
    if (open) menu.querySelector(".menu-item")?.focus();
  });
  document.addEventListener("click", (event) => { if (!menu.contains(event.target)) close(); });
  document.addEventListener("keydown", (event) => { if (event.key === "Escape" && !menu.hidden) { close(); button.focus(); } });
  menu.addEventListener("click", (event) => { if (event.target.closest("a")) close(); });
  return h("div", { class: "user-menu" }, button, menu);
}

export function renderUserSlot(slot, me, { inApp = false, signInLabel = "Sign in" } = {}) {
  if (!slot) return;
  slot.replaceChildren(me?.user
    ? accountMenu(me.user, { inApp })
    : h("a", { class: "btn btn-primary btn-sm", href: loginUrl() }, signInLabel));
}

export function initNav() {
  const toggle = document.querySelector("[data-nav-toggle]");
  if (!toggle) return;
  toggle.addEventListener("click", () => {
    const open = document.body.classList.toggle("nav-open");
    toggle.setAttribute("aria-expanded", String(open));
  });
  document.querySelectorAll(".nav-links a").forEach((a) => a.addEventListener("click", () => {
    document.body.classList.remove("nav-open");
    toggle.setAttribute("aria-expanded", "false");
  }));
}

export { githubMark };
