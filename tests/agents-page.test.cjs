// Run with node --test tests/agents-page.test.cjs.
const test = require("node:test");
const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");

const root = join(__dirname, "..");
const html = readFileSync(join(root, "assets/admin.html"), "utf8");
const bentoCss = readFileSync(join(root, "assets/bento.css"), "utf8");
const bentoJs = readFileSync(join(root, "assets/bento.js"), "utf8");

test("agents panel is structured as a dedicated two-column page with section tabs", () => {
  assert.match(html, /<button[^>]+id="nav-agents"[^>]+data-view="agents"/);
  assert.match(html, /<div id="agents-panel" class="board as-page agents-panel" data-agents-tab="all" hidden>/);
  for (const id of [
    "agents-connected-section",
    "builtin-section",
    "agent-unlock-section",
    "agents-keys-slot",
    "agents-page-menu",
    "agents-page-browser",
    "agent-list",
    "builtin-list",
  ]) {
    assert.ok(html.includes(`id="${id}"`), `missing #${id} in admin.html`);
  }
  assert.match(html, /<div class="agents-page-grid">/);
  assert.match(html, /<div class="agents-col-main">/);
  assert.match(html, /<div class="agents-col-side">/);
  for (const tab of ["all", "connected", "builtin", "security"]) {
    assert.ok(html.includes(`data-agents-tab="${tab}"`), `missing tab ${tab}`);
  }
});

test("bento.js routes agents nav to the full page and slots API keys", () => {
  assert.match(bentoJs, /agents:\s*"agents"/);
  assert.match(bentoJs, /if \(shown\("agents"\)\) return "agents";/);
  assert.match(bentoJs, /ensurePages\(/);
  assert.match(bentoJs, /"agents-panel":\s*"agents"/);
  assert.match(bentoJs, /\$\("agents-keys-slot"\)\.append\(\$\("model-api-keys"\)\)/);
});

test("bento.css hides the bento overview when viewing agents and styles the two-column grid", () => {
  assert.match(bentoCss, /#app\[data-view\]:not\(\[data-view="overview"\]\):not\(\[data-view="graph"\]\) \.bento/);
  assert.match(bentoCss, /\.agents-page-grid\s*\{[^}]*display:\s*grid;/s);
  assert.match(bentoCss, /#agents-panel\[data-agents-tab="security"\] \.agents-col-main/);
});
