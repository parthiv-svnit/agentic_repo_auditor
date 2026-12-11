// "AI provider" section of the new-audit form: pick a provider, bring a key, optionally a model.

import { api } from "./api.js";
import { h, icon } from "./dom.js";
import { forgetKey, maskKey, preference, rememberKey, savedKey, setPreference } from "./keys.js";

export function aiPicker({ providers, quota }) {
  const byKey = Object.fromEntries(providers.map((p) => [p.key, p]));
  const pref = preference();
  let provider = byKey[pref.provider] ? pref.provider : (providers[0]?.key || "groq");

  const keyInput = h("input", { class: "input mono", type: "password", id: "api-key", autocomplete: "off",
                                spellcheck: "false", "aria-describedby": "key-hint" });
  const reveal = h("button", { class: "btn btn-ghost btn-sm reveal-btn", type: "button", "aria-pressed": "false" }, "Show");
  const testButton = h("button", { class: "btn btn-sm", type: "button" }, icon("zap"), "Test key");
  const remember = h("input", { type: "checkbox", id: "remember-key" });
  const keyLabel = h("label", { for: "api-key" });
  const keyHint = h("span", { class: "hint", id: "key-hint" });
  const keyLink = h("a", { class: "key-link", target: "_blank", rel: "noopener noreferrer" });
  const savedNote = h("span", { class: "hint saved-note" });
  const testResult = h("div", { role: "status", "aria-live": "polite" });
  const modelInput = h("input", { class: "input mono", id: "model", list: "model-options", autocomplete: "off",
                                  spellcheck: "false" });
  const modelList = h("datalist", { id: "model-options" });
  const modelHint = h("span", { class: "hint" });

  const cards = providers.map((p) => {
    const radio = h("input", { type: "radio", name: "provider", value: p.key, class: "sr-only", checked: p.key === provider });
    radio.addEventListener("change", () => select(p.key));
    return h("label", { class: "provider-card", dataset: { provider: p.key } }, radio,
      h("span", { class: "provider-name" }, p.label),
      h("span", { class: `provider-note ${p.note === "Paid" ? "" : "free"}` }, p.shared_key ? "Free · shared key" : p.note));
  });

  function select(key) {
    provider = key;
    const p = byKey[key];
    cards.forEach((c) => c.classList.toggle("selected", c.dataset.provider === key));
    keyLabel.textContent = `${p.label} API key`;
    keyLink.href = p.key_url;
    keyLink.replaceChildren(`Get ${/^[aeiou]/i.test(p.label) ? "an" : "a"} ${p.label} key`, icon("external"));
    const stored = savedKey(key);
    keyInput.value = stored;
    remember.checked = Boolean(stored);
    savedNote.textContent = stored ? `Using the key saved on this device (${maskKey(stored)}).` : "";
    keyInput.placeholder = p.shared_key ? "Optional: leave empty to use the shared free key" : "Paste your key";
    keyHint.textContent = p.shared_key
      ? `Leave empty to use the shared free key (${quota?.ai_audits_left ?? 0} of ${quota?.ai_audits_per_day ?? 0} left today). `
        + "Your own key skips that limit."
      : "Required for this provider. Sent only with this audit and never stored on our server.";
    modelList.replaceChildren(...p.suggested_models.map((m) => h("option", { value: m })));
    modelInput.value = pref.provider === key && pref.model ? pref.model : p.default_model;
    modelHint.textContent = `Model names for ${p.label} start with "${p.model_prefix}"`
      + (key === "openai" ? " (or use OpenAI's plain names such as gpt-4.1-mini)." : ".");
    testResult.replaceChildren();
  }

  reveal.addEventListener("click", () => {
    const show = keyInput.type === "password";
    keyInput.type = show ? "text" : "password";
    reveal.textContent = show ? "Hide" : "Show";
    reveal.setAttribute("aria-pressed", String(show));
  });
  remember.addEventListener("change", () => {
    if (!remember.checked) { forgetKey(provider); savedNote.textContent = ""; }
  });
  testButton.addEventListener("click", async () => {
    const choice = value();
    if (!choice.api_key) {
      testResult.replaceChildren(h("div", { class: "callout" }, icon("info"), "Paste a key first."));
      return;
    }
    testButton.disabled = true;
    testButton.replaceChildren(icon("loader", "spin"), "Testing...");
    try {
      const result = await api("/api/providers/test", { method: "POST", json: { provider, api_key: choice.api_key, model: choice.model } });
      testResult.replaceChildren(h("div", { class: "callout callout-ok" }, icon("check"),
        result.status === "ok" ? `The key works with ${result.model}.`
                               : `The key is valid but rate-limited right now. Try the audit in a minute.`));
    } catch (error) {
      testResult.replaceChildren(h("div", { class: "callout callout-error" }, icon("alert"), error.message));
    }
    testButton.disabled = false;
    testButton.replaceChildren(icon("zap"), "Test key");
  });

  function value() {
    const p = byKey[provider];
    const model = modelInput.value.trim();
    return { provider, api_key: keyInput.value.trim() || undefined,
             model: model && model !== p.default_model ? model : undefined };
  }

  function persist() {
    const choice = value();
    setPreference({ provider, model: choice.model || "" });
    if (remember.checked && choice.api_key) rememberKey(provider, choice.api_key);
  }

  const element = h("div", { class: "ai-picker" },
    h("span", { class: "label" }, "AI provider"),
    h("div", { class: "provider-grid", role: "radiogroup", "aria-label": "AI provider" }, cards),
    h("div", { class: "field" },
      h("div", { class: "key-label-row" }, keyLabel, keyLink),
      h("div", { class: "key-row" }, h("div", { class: "password-wrap" }, keyInput, reveal), testButton),
      keyHint, savedNote,
      h("label", { class: "check", for: "remember-key" }, remember, h("span", {}, "Remember this key on this device"))),
    testResult,
    h("details", { class: "disclosure" }, h("summary", {}, "Choose a model (advanced)"),
      h("div", { class: "field" }, h("label", { for: "model" }, "Model"), modelInput, modelList, modelHint)));
  select(provider);
  return { element, value, persist };
}
