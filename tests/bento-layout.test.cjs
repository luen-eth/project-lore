// Run with node --test tests/bento-layout.test.cjs.
const test = require("node:test");
const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");

const html = readFileSync(join(__dirname, "../assets/admin.html"), "utf8");
const css = readFileSync(join(__dirname, "../assets/bento.css"), "utf8");
const adminCss = readFileSync(join(__dirname, "../assets/admin.css"), "utf8");

test("Orbit workspace precedes the secondary overview cards in #bento", () => {
  const start = html.indexOf('<main id="bento"');
  const end = html.indexOf("</main>", start);
  assert.ok(start !== -1 && end !== -1, "#bento container missing in admin.html");
  const bento = html.slice(start, end);

  const metricsIdx = bento.indexOf('class="metrics"');
  const serverIdx = bento.indexOf('id="card-server"');
  const clustersIdx = bento.indexOf('id="card-clusters"');
  const graphIdx = bento.indexOf('id="card-graph"');
  const feedIdx = bento.indexOf('id="feed"');

  assert.ok(metricsIdx !== -1 && serverIdx !== -1 && clustersIdx !== -1 && graphIdx !== -1 && feedIdx !== -1);
  assert.ok(metricsIdx < serverIdx, "metrics must precede #card-server");
  assert.ok(serverIdx < clustersIdx, "#card-server must precede #card-clusters");
  const panelIdx = bento.indexOf('id="orbit-panel"');
  assert.ok(feedIdx < panelIdx && panelIdx < metricsIdx, "the agent inspector follows the feed before metrics");
  assert.ok(graphIdx < feedIdx, "#card-graph must precede #feed");

  assert.match(
    bento,
    /<div id="card-server" class="card-slot"><\/div>\s*<section id="card-clusters"/,
    "#card-server must remain immediately adjacent to #card-clusters",
  );
});

test("server and clusters cards have fixed height and internal scrolling in bento.css", () => {
  assert.match(css, /--secondary-card:\s*\d+px;/);
  assert.match(
    css,
    /#card-server,\s*#card-clusters\s*\{\s*height:\s*var\(--secondary-card\);\s*min-width:\s*0;\s*min-height:\s*0;\s*overflow:\s*hidden;\s*\}/,
  );
  assert.match(css, /#card-clusters \.clusters\s*\{[^}]*overflow-y:\s*auto;/s);
  assert.match(css, /#card-server \.srv\s*\{[^}]*height:\s*100%;[^}]*overflow-y:\s*auto;/s);
  assert.match(css, /#card-server:has\(>\s*#srv\[hidden\]\)/);
});

test("integration and board card headers prevent titles from collapsing vertically", () => {
  assert.match(adminCss, /\.board-item-head\s*\{[^}]*flex-wrap:\s*wrap;/s);
  assert.match(adminCss, /\.board-title\s*\{[^}]*flex:\s*1 1 140px;[^}]*overflow-wrap:\s*break-word;/s);
  assert.match(adminCss, /\.board-id\s*\{[^}]*flex:\s*0 1 auto;[^}]*min-width:\s*0;/s);
  assert.match(adminCss, /\.integration\s+\.board-item-head\s*\{[^}]*flex-direction:\s*column;/s);
  assert.match(adminCss, /\.integration\s+\.board-title\s*\{[^}]*flex:\s*none;/s);
});
