// /login: email sign-in and sign-up, guest access, and GitHub OAuth.

import { api, getMe } from "./api.js";
import { githubMark, h, hydrateIcons, icon } from "./dom.js";
import { safeNext } from "./nav.js";

hydrateIcons();

const params = new URLSearchParams(location.search);
const next = safeNext(params.get("next"));
const OAUTH_ERRORS = {
  denied: "GitHub sign-in was cancelled.",
  state: "That sign-in attempt expired. Please try again.",
  github: "GitHub sign-in failed. Please try again.",
};

const form = document.getElementById("auth-form");
const email = document.getElementById("email");
const password = document.getElementById("password");
const name = document.getElementById("name");
const submit = document.getElementById("submit");
const errorSlot = document.getElementById("auth-error");
const tabs = [...document.querySelectorAll("[data-mode]")];
let mode = params.get("mode") === "signup" ? "signup" : "signin";
let me = { user: null, features: {} };

function showError(message) {
  errorSlot.replaceChildren(message ? h("div", { class: "callout callout-error" }, icon("alert"), h("span", {}, message)) : "");
}

function setMode(next) {
  mode = next;
  const signup = mode === "signup";
  tabs.forEach((t) => t.setAttribute("aria-selected", String(t.dataset.mode === mode)));
  document.getElementById("auth-title").textContent = signup
    ? (me.user?.provider === "guest" ? "Save your guest account" : "Create your account") : "Welcome back";
  document.getElementById("auth-subtitle").textContent = signup
    ? (me.user?.provider === "guest" ? "Add an email and password to keep the audits you have already run."
                                     : "Free. Keep your audit history and share reports.")
    : "Sign in to run audits and keep your reports.";
  document.getElementById("name-field").classList.toggle("hidden", !signup);
  document.getElementById("password-hint").classList.toggle("hidden", !signup);
  password.setAttribute("autocomplete", signup ? "new-password" : "current-password");
  submit.textContent = signup ? "Create account" : "Sign in";
  showError("");
}

function busy(button, label) {
  button.disabled = true;
  button.dataset.label = button.textContent;
  button.replaceChildren(icon("loader", "spin"), label);
  return () => { button.disabled = false; button.textContent = button.dataset.label; };
}

function renderProviders(features) {
  const slot = document.getElementById("providers");
  const buttons = [];
  if (features.github_login) {
    buttons.push(h("a", { class: "btn btn-lg btn-provider", href: "/auth/github/login" }, githubMark(), "Continue with GitHub"));
  }
  if (features.guest_login && !me.user) {
    const guest = h("button", { class: "btn btn-lg btn-provider", type: "button" }, icon("zap"), "Continue as guest");
    guest.addEventListener("click", async () => {
      const done = busy(guest, "Creating a guest account...");
      try {
        await api("/auth/guest", { method: "POST" });
        location.replace(next);
      } catch (error) { done(); showError(error.message); }
    });
    buttons.push(guest, h("p", { class: "hint guest-note" }, "No sign-up needed: a private account for this browser."));
  }
  slot.replaceChildren(...buttons);
  document.getElementById("divider").classList.toggle("hidden", !buttons.length || !features.password_login);
  form.classList.toggle("hidden", !features.password_login);
  document.querySelector(".auth-tabs").classList.toggle("hidden", !features.password_login);
  if (!buttons.length && !features.password_login) {
    showError("Sign-in is disabled on this server.");
  }
}

function validate() {
  if (!email.value.trim() || !email.checkValidity()) return "Enter a valid email address.";
  if (!password.value) return "Enter your password.";
  if (mode === "signup" && password.value.length < 8) return "Use at least 8 characters for your password.";
  return null;
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  const problem = validate();
  if (problem) { showError(problem); return; }
  showError("");
  const done = busy(submit, mode === "signup" ? "Creating account..." : "Signing in...");
  try {
    const path = mode === "signup" ? "/auth/register" : "/auth/login";
    const body = { email: email.value.trim(), password: password.value };
    if (mode === "signup") body.name = name.value.trim();
    await api(path, { method: "POST", json: body });
    location.replace(next);
  } catch (error) {
    done();
    showError(error.message);
    if (error.status === 401) { password.value = ""; password.focus(); }
  }
});

tabs.forEach((tab) => tab.addEventListener("click", () => setMode(tab.dataset.mode)));

const reveal = document.getElementById("reveal");
reveal.addEventListener("click", () => {
  const show = password.type === "password";
  password.type = show ? "text" : "password";
  reveal.textContent = show ? "Hide" : "Show";
  reveal.setAttribute("aria-pressed", String(show));
});

try { me = await getMe(); } catch { /* the page still works without /api/me */ }
// Signed-in users go straight on, except guests who came here to save their account.
if (me.user && !(me.user.provider === "guest" && mode === "signup")) location.replace(next);
renderProviders(me.features || {});
setMode(mode);
if (OAUTH_ERRORS[params.get("error")]) showError(OAUTH_ERRORS[params.get("error")]);
email.focus();
