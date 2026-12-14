// Exercise the shipped list and feed code without a browser or a server.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const test = require("node:test");
const source = fs.readFileSync(path.join(__dirname, "../assets/admin.js"), "utf8");

function section(from, to) {
  const start = source.indexOf(from);
  const end = source.indexOf(to, start);
  assert(start >= 0 && end > start);
  return source.slice(start, end);
}

function element(type, cls, textContent) {
  return {
    type, cls, textContent, children: [], dataset: {}, style: {}, classList: { add() {} },
    append(...items) { this.children.push(...items); },
    replaceChildren(...items) { this.children = items; },
    addEventListener(type, fn) { this[type] = fn; },
    insertBefore(item, next) { this.children.splice(next ? this.children.indexOf(next) : this.children.length, 0, item); },
    get lastElementChild() { return { remove: () => this.children.pop() }; },
  };
}

function fixture() {
  const dom = {};
  const state = { seen: new Set(), feed: [], lastAction: new Map(), recentActions: new Map() };
  const context = vm.createContext({
    ...require("../assets/i18n.js"),
    state, $: (id) => dom[id] ??= element(), el: element, URLSearchParams,
    noteItem: (item) => item.title,
    TOOLS: {}, agentColor: () => "", avatarNode: element, displayName: (agent) => agent,
    relative: () => "", secondsSince: () => 0, notifyPage() {},
  });
  vm.runInContext([
    source.match(/^const FEED_MAX = .+;$/m)[0],
    section("const lists = {", "async function jsonOf"),
    section("async function loadNotes()", "function noteItem("),
    section("const activityKey =", "/* ---------- Panels"),
    "this.lists = lists;",
  ].join("\n"), context);
  return context;
}

test("notes ignores late results and errors from a previous project", async () => {
  const ctx = fixture();
  const pending = [];
  ctx.api = (url) => new Promise((resolve) => pending.push((ok) => {
    const project = new URL(url, "https://example.invalid").searchParams.get("project");
    resolve({ ok, json: async () => ({
      projects: [], notes: [{ title: project }],
    }) });
  }));
  for (const success of [true, false]) {
    ctx.lists.notesProject = "first";
    const first = ctx.loadNotes();
    ctx.lists.notesProject = "second";
    const second = ctx.loadNotes();
    pending.pop()(true);
    await second;
    pending.pop()(success);
    await first;
    assert.equal(ctx.$("notes-list").children[0], "second");
    assert.equal(ctx.$("notes-status").textContent, "");
  }
});

const event = (id) => ({ id, at: String(id), agent: "a", tool: "log", targets: [], project: "p" + id });

test("catch-up fills gaps once without replacing newer live events", () => {
  const ctx = fixture();
  ctx.addToFeed(event(1), true);
  ctx.addToFeed(event(3), true);
  ctx.reconcileFeed([event(2), event(1)]);
  ctx.reconcileFeed([event(3), event(2)]);
  assert.deepEqual(ctx.state.feed.map((row) => row.id), [3, 2, 1]);
  assert.deepEqual(ctx.$("feed-list").children.map((row) => row.dataset.at), ["3", "2", "1"]);
  assert.equal(ctx.state.lastAction.get("a").id, 3);
});

test("100,000 events keep only the feed window and five recent projects", () => {
  const ctx = fixture();
  for (let id = 1; id <= 100000; id++) ctx.addToFeed(event(id), true);
  ctx.addToFeed(event(100000), true);
  ctx.addToFeed(event(1), true);
  assert.equal(ctx.state.feed.length, 120);
  assert.equal(ctx.state.seen.size, 120);
  assert.equal(ctx.state.recentActions.size, 5);
  assert.equal(ctx.state.feed.at(-1).id, 99881);
  assert.equal(ctx.$("feed-list").children.length, 120);
});
