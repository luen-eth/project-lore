// Run with node --test tests/pages-no-popups.test.cjs.
const test = require("node:test");
const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");

const root = join(__dirname, "..");
const html = readFileSync(join(root, "assets/admin.html"), "utf8");
const adminJs = readFileSync(join(root, "assets/admin.js"), "utf8");
const bentoJs = readFileSync(join(root, "assets/bento.js"), "utf8");
const bentoCss = readFileSync(join(root, "assets/bento.css"), "utf8");

test("redundant To-do UI is removed from admin HTML and JS while MCP graph support stays", () => {
  for (const needle of ['id="todo"', 'id="todo-toggle"', 'data-view="todo"', 'id="more-todo"']) {
    assert.ok(!html.includes(needle), `unexpected ${needle} remaining in admin.html`);
  }
  assert.ok(!adminJs.includes("loadTodo"), "loadTodo should be removed from admin.js");
  assert.ok(!bentoJs.includes("todo-toggle"), "todo-toggle should not be referenced in bento.js");
  assert.match(adminJs, /\btodo_add\b/, "feed activity verb for MCP todo_add stays");
});

test("sidebar More toggle uses an expand chevron without text", () => {
  assert.match(
    html,
    /<details class="nav-more">\s*<summary aria-label="More" title="More"><svg class="nav-more-chevron"[^>]*><path d="m6 9 6 6 6-6"\/><\/svg><\/summary>/,
  );
  const navMore = html.match(/<details class="nav-more">[\s\S]*?<\/details>/);
  assert.ok(navMore, "missing <details class=\"nav-more\"> in admin.html");
  assert.ok(!navMore[0].includes("<span>More</span>"));
  assert.match(bentoCss, /\.nav-more\[open\]\s*>\s*summary\s+\.nav-more-chevron\s*\{[^}]*rotate\(180deg\)/);
});

test("every sidebar and settings panel is a dedicated page with no popup scrim", () => {
  for (const id of ["notes", "backup", "profile", "users", "agents-panel", "board", "files", "integrations", "gateway"]) {
    const match = html.match(new RegExp(`id="${id}"\\s+class="([^"]+)"`));
    assert.ok(match, `missing panel #${id} with class attribute in admin.html`);
    assert.ok(match[1].split(/\s+/).includes("as-page"), `#${id} must include .as-page class`);
  }

  for (const mod of ["servers.js", "databases.js", "browser.js", "whatsapp.js", "vaultfiles.js", "wallets.js"]) {
    const src = readFileSync(join(root, "assets", mod), "utf8");
    assert.match(src, /\bas-page\b/, `${mod} must create its panel with .as-page`);
    assert.ok(!src.includes("todo-toggle"), `${mod} must not reference removed todo-toggle`);
  }

  assert.ok(!bentoJs.includes("panel-scrim"), "panel-scrim popup overlay must be removed from bento.js");
  assert.ok(!bentoJs.includes("popup-close"), "popup-close button logic must be removed from bento.js");
  assert.match(bentoJs, /const PAGE_SELECTOR = ":scope > \.board, :scope > \.profile, :scope > \.backup";/);
  assert.match(bentoJs, /\$\("notes-toggle"\)\s*\|\|\s*\$\("files-toggle"\)/);
  assert.match(bentoJs, /DESTINATIONS\.servers\s*=/);
  assert.match(bentoJs, /DESTINATIONS\.databases\s*=/);
  assert.match(bentoJs, /DESTINATIONS\.browser\s*=/);

  assert.ok(!bentoCss.includes(".panel-scrim"), "panel-scrim CSS must be removed from bento.css");
  assert.ok(!bentoCss.includes(".popup-close"), "popup-close CSS must be removed from bento.css");
  assert.match(bentoCss, /#app\[data-view\]:not\(\[data-view="overview"\]\):not\(\[data-view="graph"\]\) \.bento\s*\{\s*visibility:\s*hidden;\s*\}/);
  assert.match(bentoCss, /#app > \.profile\.reauth-front\s*\{\s*z-index:\s*10;\s*\}/);
});

test("page navigation observes panel visibility without reacting to its own title updates", () => {
  const { runInNewContext } = require("node:vm");
  const observers = [];
  class MutationObserver {
    constructor(callback) { this.callback = callback; }
    observe(target, options) { observers.push({ target, options, callback: this.callback }); }
  }
  const pages = [];
  const app = { querySelectorAll: () => pages };
  const panel = (id) => ({ id, parentElement: app, hidden: true, classList: { contains: () => true } });
  const elements = { side: panel("side"), "memories-view": panel("memories-view") };
  const board = panel("board");
  pages.push(board);
  let updates = 0;
  let closed = 0;
  const start = bentoJs.indexOf("const PAGE_SELECTOR");
  const end = bentoJs.indexOf("// Projects left", start);
  assert.ok(start >= 0 && end > start);
  runInNewContext(bentoJs.slice(start, end), {
    app, MutationObserver, $: (id) => elements[id],
    syncNav: () => updates++,
    DESTINATIONS: { board: { shown: () => true, close: () => closed++ } },
  });
  // A subtree listener also sees #page-title.textContent writes in syncNav.
  const appObservers = observers.filter(({ target }) => target === app);
  assert.ok(appObservers.every(({ options }) => !options.subtree));
  const added = panel("servers");
  pages.push(added);
  appObservers.find(({ options }) => options.childList).callback([{ type: "childList", target: app }]);
  const listener = observers.find(({ target }) => target === added);
  assert.ok(listener.options.attributeFilter.includes("hidden"));
  added.hidden = false;
  listener.callback([{ type: "attributes", target: added, attributeName: "hidden" }]);
  assert.equal(closed, 1);
  assert.equal(updates, 1);
});
