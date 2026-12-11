// API keys a user chose to remember on this device (opt-in), plus the last-used
// provider/model. Keys never go to our server except inside the request that uses them.

const KEYS = "ara-api-keys";
const PREF = "ara-ai-pref";

function read(name) {
  try { return JSON.parse(localStorage.getItem(name) || "{}") || {}; } catch { return {}; }
}

function write(name, value) {
  try { localStorage.setItem(name, JSON.stringify(value)); } catch { /* storage disabled: nothing to do */ }
}

export const savedKeys = () => read(KEYS);
export const savedKey = (provider) => savedKeys()[provider] || "";

export function rememberKey(provider, key) {
  write(KEYS, { ...savedKeys(), [provider]: key });
}

export function forgetKey(provider) {
  const keys = savedKeys();
  delete keys[provider];
  write(KEYS, keys);
}

export const preference = () => read(PREF);
export const setPreference = (value) => write(PREF, { ...preference(), ...value });

export function maskKey(key) {
  return key.length > 12 ? `${key.slice(0, 4)}…${key.slice(-4)}` : "••••";
}
