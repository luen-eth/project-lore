/* Shared by the workspace, consent, unlock and terminal pages. Loads in
   <head> before first paint so light/dark mode never flashes, and stays
   completely CSP-compliant (no inline script or style). */
(() => {
  "use strict";

  const KEY = "lore.workspace.theme";
  const PREFERENCES = new Set(["dark", "light", "system"]);

  function normalizePreference(value) {
    return typeof value === "string" && PREFERENCES.has(value) ? value : "dark";
  }

  function resolveTheme(preference, systemLight) {
    const normalized = normalizePreference(preference);
    if (normalized === "light") return "light";
    if (normalized === "system") return systemLight ? "light" : "dark";
    return "dark";
  }

  const browser = typeof document !== "undefined";
  if (!browser) {
    module.exports = { normalizePreference, resolveTheme, KEY };
    return;
  }

  const root = document.documentElement;
  const media = typeof window.matchMedia === "function"
    ? window.matchMedia("(prefers-color-scheme: light)")
    : null;

  let stored = null;
  try { stored = localStorage.getItem(KEY); } catch { /* Private browsing. */ }

  let currentPreference = normalizePreference(stored);
  let currentTheme = resolveTheme(currentPreference, media ? media.matches : false);

  function labelFor(theme) {
    const source = theme === "light" ? "Switch to dark mode" : "Switch to light mode";
    return typeof window.loreText === "function" ? window.loreText(source) : source;
  }

  function syncControls() {
    if (typeof document.querySelectorAll !== "function") return;
    for (const select of document.querySelectorAll("select[data-theme-select]")) {
      select.value = currentPreference;
    }
    const label = labelFor(currentTheme);
    for (const button of document.querySelectorAll("[data-theme-toggle]")) {
      button.setAttribute("aria-pressed", String(currentTheme === "light"));
      button.setAttribute("aria-label", label);
      button.title = label;
    }
  }

  function apply(pref, options) {
    const persist = !!(options && options.persist);
    const notify = !!(options && options.notify);
    currentPreference = normalizePreference(pref);
    currentTheme = resolveTheme(currentPreference, media ? media.matches : false);
    if (root && root.dataset) {
      root.dataset.theme = currentTheme;
      root.dataset.themePreference = currentPreference;
    }
    if (persist) {
      try { localStorage.setItem(KEY, currentPreference); } catch { /* Private browsing. */ }
    }
    syncControls();
    if (notify && typeof window.dispatchEvent === "function" && typeof CustomEvent === "function") {
      window.dispatchEvent(new CustomEvent("lore-theme", {
        detail: { preference: currentPreference, theme: currentTheme },
      }));
    }
    return currentTheme;
  }

  window.loreTheme = {
    get: () => currentPreference,
    resolved: () => currentTheme,
    isLight: () => currentTheme === "light",
    set: (pref) => apply(pref, { persist: true, notify: true }),
    toggle: () => apply(currentTheme === "light" ? "dark" : "light", { persist: true, notify: true }),
    sync: syncControls,
  };

  apply(currentPreference);

  if (media) {
    const onSystemChange = () => {
      if (currentPreference === "system") apply("system", { notify: true });
    };
    if (typeof media.addEventListener === "function") media.addEventListener("change", onSystemChange);
    else if (typeof media.addListener === "function") media.addListener(onSystemChange);
  }

  if (typeof window.addEventListener === "function") {
    window.addEventListener("storage", (event) => {
      if (event.key === KEY) apply(event.newValue, { notify: true });
    });
  }

  function bindControls() {
    if (typeof document.querySelectorAll !== "function") return;
    for (const select of document.querySelectorAll("select[data-theme-select]")) {
      if (select.dataset && select.dataset.themeBound === "1") continue;
      if (select.dataset) select.dataset.themeBound = "1";
      select.addEventListener("change", () => window.loreTheme.set(select.value));
    }
    for (const button of document.querySelectorAll("[data-theme-toggle]")) {
      if (button.dataset && button.dataset.themeBound === "1") continue;
      if (button.dataset) button.dataset.themeBound = "1";
      button.addEventListener("click", () => window.loreTheme.toggle());
    }
    syncControls();
  }

  if (document.readyState === "loading" && typeof document.addEventListener === "function") {
    document.addEventListener("DOMContentLoaded", bindControls, { once: true });
  } else {
    bindControls();
  }
})();
