// Run with node --test tests/theme.test.cjs
const test = require("node:test");
const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");
const vm = require("node:vm");
const { normalizePreference, resolveTheme, KEY } = require("../assets/theme.js");

const root = join(__dirname, "..");
const read = (rel) => readFileSync(join(root, rel), "utf8");

function makeBrowser({ stored = null, systemLight = false } = {}) {
  const storage = new Map(stored === null ? [] : [[KEY, stored]]);
  const winListeners = new Map();
  const mediaListeners = [];
  const emitted = [];

  const select = {
    value: "",
    dataset: {},
    listeners: {},
    addEventListener(name, fn) { this.listeners[name] = fn; },
  };
  const button = {
    dataset: {},
    attrs: {},
    title: "",
    listeners: {},
    setAttribute(k, v) { this.attrs[k] = v; },
    addEventListener(name, fn) { this.listeners[name] = fn; },
  };

  const media = {
    matches: systemLight,
    addEventListener(name, fn) { if (name === "change") mediaListeners.push(fn); },
  };

  const window = {
    loreText: (s) => s,
    matchMedia: (q) => q === "(prefers-color-scheme: light)" ? media : { matches: false, addEventListener() {} },
    addEventListener(name, fn) {
      if (!winListeners.has(name)) winListeners.set(name, []);
      winListeners.get(name).push(fn);
    },
    dispatchEvent(event) {
      emitted.push(event);
      for (const fn of winListeners.get(event.type) || []) fn(event);
    },
  };

  const document = {
    readyState: "complete",
    documentElement: { dataset: {} },
    addEventListener() {},
    querySelectorAll(selector) {
      if (selector === "select[data-theme-select]") return [select];
      if (selector === "[data-theme-toggle]") return [button];
      return [];
    },
  };

  class CustomEvent {
    constructor(type, init) {
      this.type = type;
      this.detail = init?.detail;
    }
  }

  const context = vm.createContext({
    window,
    document,
    CustomEvent,
    localStorage: {
      getItem: (k) => storage.has(k) ? storage.get(k) : null,
      setItem: (k, v) => storage.set(k, v),
    },
  });

  vm.runInContext(read("assets/theme.js"), context);

  return {
    window,
    document,
    select,
    button,
    storage,
    emitted,
    setSystemLight(value) {
      media.matches = value;
      for (const fn of mediaListeners) fn({ matches: value });
    },
    fireStorage(key, newValue) {
      for (const fn of winListeners.get("storage") || []) fn({ key, newValue });
    },
  };
}

test("normalizePreference and resolveTheme handle valid and invalid values", () => {
  assert.equal(normalizePreference("dark"), "dark");
  assert.equal(normalizePreference("light"), "light");
  assert.equal(normalizePreference("system"), "system");
  assert.equal(normalizePreference("sepia"), "dark");
  assert.equal(normalizePreference(null), "dark");
  assert.equal(normalizePreference(undefined), "dark");

  assert.equal(resolveTheme("dark", true), "dark");
  assert.equal(resolveTheme("light", false), "light");
  assert.equal(resolveTheme("system", false), "dark");
  assert.equal(resolveTheme("system", true), "light");
  assert.equal(resolveTheme("invalid", true), "dark");
});

test("theme.js initializes synchronously from localStorage and defaults to dark", () => {
  const def = makeBrowser();
  assert.equal(def.document.documentElement.dataset.theme, "dark");
  assert.equal(def.document.documentElement.dataset.themePreference, "dark");
  assert.equal(def.select.value, "dark");
  assert.equal(def.button.attrs["aria-pressed"], "false");
  assert.equal(def.button.attrs["aria-label"], "Switch to light mode");

  const light = makeBrowser({ stored: "light" });
  assert.equal(light.document.documentElement.dataset.theme, "light");
  assert.equal(light.document.documentElement.dataset.themePreference, "light");
  assert.equal(light.select.value, "light");
  assert.equal(light.button.attrs["aria-pressed"], "true");
  assert.equal(light.button.attrs["aria-label"], "Switch to dark mode");
});

test("loreTheme.toggle switches theme, persists, notifies, and syncs controls", () => {
  const env = makeBrowser({ stored: "dark" });
  env.window.loreTheme.toggle();
  assert.equal(env.document.documentElement.dataset.theme, "light");
  assert.equal(env.storage.get(KEY), "light");
  assert.equal(env.select.value, "light");
  assert.equal(env.button.attrs["aria-pressed"], "true");
  assert.equal(env.button.title, "Switch to dark mode");
  assert.deepEqual({ ...env.emitted.at(-1).detail }, { preference: "light", theme: "light" });

  env.window.loreTheme.toggle();
  assert.equal(env.document.documentElement.dataset.theme, "dark");
  assert.equal(env.storage.get(KEY), "dark");
  assert.equal(env.button.attrs["aria-pressed"], "false");
  assert.deepEqual({ ...env.emitted.at(-1).detail }, { preference: "dark", theme: "dark" });
});

test("system preference tracks prefers-color-scheme changes live", () => {
  const env = makeBrowser({ stored: "dark", systemLight: false });
  env.window.loreTheme.set("system");
  assert.equal(env.document.documentElement.dataset.themePreference, "system");
  assert.equal(env.document.documentElement.dataset.theme, "dark");

  env.setSystemLight(true);
  assert.equal(env.document.documentElement.dataset.theme, "light");
  assert.deepEqual({ ...env.emitted.at(-1).detail }, { preference: "system", theme: "light" });

  env.setSystemLight(false);
  assert.equal(env.document.documentElement.dataset.theme, "dark");
  assert.deepEqual({ ...env.emitted.at(-1).detail }, { preference: "system", theme: "dark" });
});

test("cross-tab storage event updates theme and dispatches lore-theme", () => {
  const env = makeBrowser({ stored: "dark" });
  env.fireStorage("other.key", "light");
  assert.equal(env.document.documentElement.dataset.theme, "dark");
  assert.equal(env.emitted.length, 0);

  env.fireStorage(KEY, "light");
  assert.equal(env.document.documentElement.dataset.theme, "light");
  assert.equal(env.select.value, "light");
  assert.deepEqual({ ...env.emitted.at(-1).detail }, { preference: "light", theme: "light" });
});

test("all HTML pages and OAuth refusal page load /admin/theme.js without inline scripts or styles", () => {
  for (const file of ["assets/admin.html", "assets/consent.html", "assets/unlock.html", "assets/terminal.html"]) {
    const html = read(file);
    assert.match(html, /<meta name="color-scheme" content="dark light">/, file);
    assert.match(html, /<script src="\/admin\/theme\.js"><\/script>/, file);
    const head = html.slice(0, html.indexOf("</head>"));
    assert.ok(head.includes("/admin/theme.js"), `${file} must load theme.js in <head>`);
    assert.doesNotMatch(html, /<script(?![^>]*\bsrc=)/i, `${file} must not contain inline scripts`);
    assert.doesNotMatch(html, /<style\b/i, `${file} must not contain inline styles`);
  }

  const oauth = read("src/oauth.rs");
  const errorPage = oauth.slice(oauth.indexOf("fn error_page("), oauth.indexOf("fn escape_html("));
  assert.match(errorPage, /color-scheme\\" content=\\"dark light\\"/);
  assert.match(errorPage, /<script src=\\"\/admin\/theme\.js\\"><\/script>/);
});

test("all workspace stylesheets define html[data-theme=\"light\"] rules", () => {
  for (const file of [
    "assets/admin.css",
    "assets/bento.css",
    "assets/builtin.css",
    "assets/consent.css",
    "assets/gateway.css",
    "assets/stats.css",
    "assets/terminal.css",
    "assets/vaults.css",
  ]) {
    const css = read(file);
    assert.match(css, /html\[data-theme="light"\]/, file);
  }
});

test("base light-mode controls use CSS variables instead of high-specificity element overrides", () => {
  for (const file of ["assets/admin.css", "assets/bento.css"]) {
    const css = read(file);
    assert.doesNotMatch(css, /html\[data-theme="light"\]\s+button\s*\{/, file);
    assert.doesNotMatch(css, /html\[data-theme="light"\]\s+button\.ghost\s*\{/, file);
    assert.doesNotMatch(css, /html\[data-theme="light"\]\s+button\.tool\s*\{/, file);
    assert.doesNotMatch(css, /html\[data-theme="light"\]\s+input\s*,/, file);
  }
});
