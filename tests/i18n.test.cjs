// Run with node --test tests/i18n.test.cjs
const test = require("node:test");
const assert = require("node:assert/strict");
const { readFileSync, readdirSync } = require("node:fs");
const { join } = require("node:path");
const vm = require("node:vm");
const { resolveLanguage } = require("../assets/i18n.js");
const messages = require("../assets/locales.js");
const assets = join(__dirname, "../assets");
const read = name => readFileSync(join(assets, name), "utf8");
const id = text => text.trim().replace(/\s+/g, " ");

function page(language) {
  const context = vm.createContext({
    LORE_MESSAGES: messages, window: {}, history: {}, navigator: { languages: ["en-US"] },
    localStorage: { getItem: key => key === "lore.workspace.language" ? language : null },
    document: { documentElement: {}, querySelectorAll: () => [] },
  });
  vm.runInContext(read("i18n.js"), context);
  assert.equal(context.document.documentElement.lang, language);
  return context.window;
}

test("an explicit choice takes priority over supported regional browser languages", () => {
  assert.equal(resolveLanguage(["tr", "fr-FR"]), "tr");
  assert.equal(resolveLanguage(["xx", "fr-CA", "tr"]), "fr");
  assert.equal(resolveLanguage(["ru_RU"]), "ru");
  assert.equal(resolveLanguage([null, "constructor", "it-IT"]), "en");
});

test("every translation preserves placeholders and the Agent term", () => {
  const slots = value => (value.match(/\{\d+\}/g) || []).sort();
  for (const [key, values] of Object.entries(messages)) {
    assert.equal(values.length, 3, key);
    for (const text of values) {
      assert.ok(text.trim().length, key);
      assert.deepEqual(slots(text), slots(key), key);
      assert.doesNotMatch(text, /\bajan|агент|<unk>/iu, key);
      if (/\bagents?\b/i.test(key.replaceAll("docker-compose.agents.yml", ""))) assert.match(text, /Agent/, key);
      for (const term of key.match(/LORE_[A-Z_]+|docker compose -f docker-compose.agents.yml up -d|docker-compose.agents.yml|RESTORE|claude setup-token/g) || []) {
        assert(text.includes(term), key + " – " + term);
      }
    }
  }
});

test("the settings menu, dashboard and live feed follow the same language", () => {
  for (const [lang, sections, projects, active] of [
    ["en", "Sections", "Projects", "Active agents"],
    ["tr", "Bölümler", "Projeler", "Aktif Agent"],
    ["fr", "Rubriques", "Projets", "Agents actifs"],
    ["ru", "Разделы", "Проекты", "Активные Agent"],
  ]) {
    const { loreText } = page(lang);
    assert.equal(loreText("Sections"), sections);
    assert.equal(loreText("Projects"), projects);
    assert.equal(loreText("Active agents"), active);
    const code = read("admin.js");
    const summary = vm.runInNewContext(code.slice(code.indexOf("function activitySummary("),
      code.indexOf("function secondsSince(")) + "\nactivitySummary", { loreText });
    const raw = "GET account owners → 200";
    assert.equal(summary({ tool: "log", summary: raw }), raw);
    assert.equal(summary({ tool: "github", summary: raw }), "GET " + loreText("account owners") + " → 200");
    assert.equal(loreText(" {0} ", "Projects $& {1}"), " Projects $& {1} ");
    if (lang !== "en") {
      for (const verb of ["called GitHub (organization)", "called GitHub (personal)", "called Dokploy"]) {
        assert.notEqual(loreText(verb), verb);
      }
    }
  }
});

test("counts use language-specific nouns, including the three Russian integer forms", () => {
  assert.equal(page("tr").loreCount(4, "file"), "4 dosya");
  assert.equal(page("fr").loreCount(2, "memory"), "2 mémoires");
  const { loreCount } = page("ru");
  for (const [n, word] of [[1, "файл"], [2, "файла"], [5, "файлов"], [11, "файлов"], [21, "файл"]]) {
    assert.equal(loreCount(n, "file"), n + " " + word);
  }
});

test("all static pages load the catalog before their controllers and have translated text", () => {
  const unchanged = new Set(["lore", "project-lore", "Lore Gateway", "RESTORE", "Cloudflare", "Dokploy",
    "WhatsApp", "xxxx-xxxx-xxxx-xxxx", "docs/ideas.md", "https://git.example.com", "https://deploy.example.com",
    "imap.example.com", "me@example.com"]);
  for (const file of ["admin.html", "consent.html", "terminal.html", "unlock.html"]) {
    const html = read(file);
    const first = html.indexOf("/admin/locales.js");
    const next = html.indexOf("/admin/i18n.js");
    const own = file === "terminal.html" ? "/admin/terminal.js" : file === "unlock.html" ? "/admin/unlock.js" : "/admin/signin.js";
    assert(first >= 0 && next > first && next < html.indexOf(own));
    const markup = html.replace(/<!--[\s\S]*?-->/g, "").replace(/<(code|pre|script|style|kbd|svg)\b[^>]*>[\s\S]*?<\/\1>/g, "\x00");
    const texts = markup.replace(/<[^>]*>/g, "\x00").split("\x00");
    for (const [, attr] of markup.matchAll(/\b(?:aria-label|title|placeholder|alt)="([^"]+)"/g)) texts.push(attr);
    for (const text of texts) {
      const source = id(text.replaceAll("&amp;", "&").replaceAll("&#39;", "'"));
      if (/[a-z]/i.test(source) && !unchanged.has(source)) assert(Object.hasOwn(messages, source), file + " – " + source);
    }
  }
});

test("all literal UI calls have entries and all registered tools have feed descriptions", () => {
  for (const file of readdirSync(assets).filter(name => name.endsWith(".js"))) {
    for (const [, literal] of read(file).matchAll(/\bloreText\(("(?:[^"\\]|\\.)*")/g)) {
      const source = id(JSON.parse(literal));
      assert(Object.hasOwn(messages, source), file + " – " + source);
    }
  }
  const tools = read("admin.js");
  for (const [, name] of read("../src/toolui.rs").matchAll(/tool: "(\w+)"/g)) {
    assert(tools.includes(name + ": { verb: loreText("), name);
  }
});
