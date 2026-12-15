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
    const summary = vm.runInNewContext(code.slice(code.indexOf("const activityPatterns ="),
      code.indexOf("function secondsSince(")) + "\nactivitySummary", {
        loreText, loreCount: page(lang).loreCount, KIND_LABEL: { note: loreText("Note") },
      });
    const title = "Projects $& {1}";
    assert.equal(summary({ tool: "log", summary: "[note] " + title }), "[" + loreText("Note") + "] " + title);
    assert.equal(summary({ tool: "tasks", summary: "13 tasks" }), page(lang).loreCount(13, "task"));
    assert.equal(summary({ tool: "send", summary: "message #1: " + title }), loreText("message #{0} · {1}", 1, title));
    assert.equal(summary({ tool: "hello", summary: "13 tasks" }), "13 tasks");
    assert.equal(summary({ tool: "users", summary: "Alex changed their password" }), loreText("{0} changed their password", "Alex"));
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

test("known server errors and permission messages are covered in every language", () => {
  const rust = join(__dirname, "../src/admin");
  const files = ["admin.rs", "unlock.rs", ...readdirSync(rust).filter(f => f.endsWith(".rs")).map(f => "admin/" + f)];
  for (const file of files) {
    const content = readFileSync(join(__dirname, "../src", file), "utf8").split("#[cfg(test)]\nmod tests")[0].replace(/\\\n\s*/g, "");
    for (const match of content.matchAll(/(?:\b\w+\(\s*StatusCode::[A-Z_]+,\s*|"(?:message|error)"\s*:\s*|\b(?:bad_request|forbidden|bail!|denied|error)\(\s*)"([^"\n\\]{4,240})"/g)) {
      const source = id(match[1]);
      if (!/[{}]/.test(source)) assert(Object.hasOwn(messages, source), file + " – " + source);
    }
  }
  for (const language of ["en", "tr", "fr", "ru"]) {
    const { loreText } = page(language);
    for (const phrase of ["sign in first", "this needs the write permission", "Could not load GraphQL keys."]) {
      if (language === "en") assert.equal(loreText(phrase), phrase);
      else assert.notEqual(loreText(phrase), phrase);
    }
    const input = "Projects {0} $&";
    assert(loreText("Revoke the key for {0}?", input).includes(input));
    assert.equal(loreText("GET /v1/unknown"), "GET /v1/unknown");
  }
});

test("durations and account state have the correct meaning", () => {
  const ru = page("ru");
  assert.equal(ru.loreText("disabled"), "отключено");
  assert.equal(ru.loreText("(timed out)"), "(время ожидания истекло)");
  for (const [n, unit] of [[1, "час"], [2, "часа"], [5, "часов"], [11, "часов"], [21, "час"]]) {
    assert.equal(ru.loreCount(n, "hour"), n + " " + unit);
  }
  assert.equal(page("tr").loreCount(3, "hour"), "3 saat");
  assert.equal(page("fr").loreCount(1, "minute"), "1 minute");
  assert.equal(page("fr").loreText("no"), "non");
  assert.equal(page("fr").loreText("disabled"), "désactivé");
  assert.equal(page("en").loreCount(2, "hour"), "2 hours");
});

test("every structured activity pattern and OAuth refusal has a translation", () => {
  const code = read("admin.js");
  const formats = vm.runInNewContext(code.slice(code.indexOf("const activityPatterns ="),
    code.indexOf("function activitySummary(")) + "\nactivityPatterns");
  for (const [tool, patterns] of Object.entries(formats)) {
    for (const [, key] of patterns) assert(Object.hasOwn(messages, key), tool + " – " + key);
  }

  const oauth = read("../src/oauth.rs").replace(/\\\n\s*/g, "");
  const page = oauth.slice(oauth.indexOf("fn error_page("), oauth.indexOf("fn escape_html("));
  assert(page.includes("/admin/locales.js") && page.includes("/admin/i18n.js"));
  for (const [, key] of page.matchAll(/<(?:title|h1|p|label)\b[^>]*>([^<>\n{}]+)</gi)) {
    assert(Object.hasOwn(messages, id(key)), key);
  }
  const errors = [...oauth.matchAll(/error_page\(\s*StatusCode::\w+,\s*"([^"]+)"/g)];
  assert(errors.length >= 6);
  for (const [, key] of errors) assert(Object.hasOwn(messages, id(key)), key);
});

test("runner labels and queue explanations respect language and preserve names and notes", () => {
  const code = read("builtin.js");
  for (const lang of ["en", "tr", "fr", "ru"]) {
    const { loreText } = page(lang);
    const { STATUS_LABEL, QUEUE_LABEL, queueReason } = vm.runInNewContext(
      code.slice(code.indexOf("const STATUS_LABEL ="), code.indexOf("async function loadRunner()")) +
        "\n({ STATUS_LABEL, QUEUE_LABEL, queueReason })", { loreText, loreLocale: lang });
    assert.equal(STATUS_LABEL.stopped, loreText("stopped"));
    assert.equal(QUEUE_LABEL.not_idle, loreText("not idle"));
    const note = "Projects {0} $&";
    const prefix = "taken or skipped since it was last touched";
    assert.equal(queueReason(prefix + ": " + note), loreText(prefix) + ": " + note);
    const text = queueReason("next when an agent is free; waiting: Projects: not signed in");
    assert(text.includes("Projects: " + loreText("not signed in")));
    if (lang !== "en") {
      assert(!text.includes("waiting:"));
      assert(!text.includes("not signed in"));
    }
  }
});

test("sign-in flags are outside the cards and cover every workspace language", () => {
  for (const [file, container] of [["admin.html", '<section id="login"'], ["consent.html", '<main class="consent"']]) {
    const html = read(file);
    const picker = html.match(/<details class="login-language">[\s\S]*?<\/details>/);
    assert(picker && picker.index + picker[0].length < html.indexOf(container), file);
    assert.match(picker[0], /<summary aria-label="Language">/);
    assert.doesNotMatch(html.match(/<form id="(?:consent-login|login-form)"[\s\S]*?<\/form>/)[0], /data-language|language-choice/);
  }
  assert.match(read("admin.html"), /<select data-language id="workspace-language">/);
  const flags = [...read("bento.css").matchAll(/\[data-flag="([a-z]+)"\]/g)].map(match => match[1]);
  assert.deepEqual(flags.sort(), ["en", "fr", "ru", "tr"]);
});

test("the active flag and its alternatives use the saved language and persist changes", () => {
  const names = { en: "English", tr: "Türkçe", fr: "Français", ru: "Русский" };
  for (const language of Object.keys(names)) {
    const element = () => ({
      dataset: {}, setAttribute(k, v) { this[k] = v; }, addEventListener(k, fn) { this[k] = fn; },
    });
    const summary = element(), choices = [];
    const picker = {
      ...element(),
      querySelector: selector => selector === "summary" ? summary : { append: node => choices.push(node) },
    };
    const saved = {};
    let reloaded = false;
    vm.runInNewContext(read("i18n.js"), {
      LORE_MESSAGES: messages, window: {}, navigator: {},
      history: { replaceState() {} }, location: { reload() { reloaded = true; } },
      localStorage: { getItem: () => language, setItem: (key, value) => { saved[key] = value; } },
      document: {
        documentElement: {}, createElement: element, addEventListener() {},
        querySelectorAll: selector => selector === ".login-language" ? [picker] : [],
      },
    });
    assert.equal(summary.dataset.flag, language);
    assert(summary["aria-label"].includes(names[language]));
    assert.deepEqual(choices.map(button => button.dataset.flag), Object.keys(names).filter(code => code !== language));
    for (const button of choices) assert.equal(button["aria-label"], names[button.lang]);
    choices[0].click();
    assert.equal(saved["lore.workspace.language"], choices[0].lang);
    assert(reloaded);
  }
});
