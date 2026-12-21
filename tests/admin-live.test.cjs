// Run without building Rust: node --test tests/admin-live.test.cjs
// Exercise the shipped live-update controller with a deterministic clock
// and fake HTTP/EventSource surfaces; no server or browser is contacted.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const test = require("node:test");

const source = fs.readFileSync(path.join(__dirname, "../assets/admin.js"), "utf8");
test("admin script can load when the page already defines rgb", () => {
  new vm.Script("const rgb = 0;\n" + source);
});

const start = source.indexOf("function connectStream() {");
const end = source.indexOf("function tickClock() {", start);
assert(start >= 0 && end > start, "live-update controller is present");
const constants = ["FALLBACK_POLL_MS", "LIVE_RECONCILE_MS", "STREAM_SILENCE_MS", "ALL_PERMISSIONS"]
  .map((name) => source.match(new RegExp(`^const ${name} = .+;$`, "m"))[0]).join("\n");
const controller = constants + "\n" + source.slice(start, end);
const drain = () => new Promise((resolve) => setImmediate(resolve));

function fixture() {
  let now = 0;
  const requests = [];
  const listeners = new Map();
  const nodes = new Map();
  const session = {
    authenticated: true, username: "reader", role: "viewer", permissions: [],
    stored: true, break_glass: false, build: "build-one",
  };
  const pulse = { agents: [], open_sessions: 0, open_tasks: 0, files: 0, version: "one" };
  class FakeSource {
    static OPEN = 1;
    constructor() { this.readyState = 0; this.handlers = new Map(); this.closed = false; }
    addEventListener(type, callback) {
      if (!this.handlers.has(type)) this.handlers.set(type, []);
      this.handlers.get(type).push(callback);
    }
    emit(type, data = {}) {
      if (type === "open") this.readyState = FakeSource.OPEN;
      if (type === "error") this.readyState = 0;
      for (const callback of this.handlers.get(type) || []) callback({ data: JSON.stringify(data) });
    }
    close() { this.closed = true; this.readyState = 2; }
  }
  const state = {
    source: null, dropped: false, polling: false, pollAgain: false,
    lastStreamAt: 0, lastPulseAt: 0, build: session.build,
    username: session.username, role: session.role, stored: session.stored,
    breakGlass: false, perms: new Set(), version: "one", agents: [],
    openSessions: 0, openTasks: 0, fileCount: 0,
  };
  const context = {
    ...require("../assets/i18n.js"),
    state, EventSource: FakeSource, performance: { now: () => now },
    document: { hidden: false, addEventListener: (name, callback) => listeners.set(name, callback) },
    window: { dispatchEvent() {}, addEventListener: (name, callback) => listeners.set(name, callback) }, CustomEvent: class {},
    saveGraphView: () => { context.savedGraph = (context.savedGraph || 0) + 1; },
    graph: { working: new Map(), work() {} },
    location: { reload: () => { context.reloaded = true; } },
    $: (id) => {
      if (!nodes.has(id)) nodes.set(id, { classList: { toggle() {} }, textContent: "" });
      return nodes.get(id);
    },
    api: async (url) => {
      requests.push(url);
      if (context.intercept) {
        const intercepted = await context.intercept(url);
        if (intercepted) return intercepted;
      }
      const value = url.endsWith("/session") ? { ...session }
        : url.endsWith("/pulse") ? { ...pulse } : { runs: [] };
      return { ok: true, json: async () => value };
    },
    fetch: async () => ({ json: async () => ({ ...session }) }),
    applySession: (value) => {
      context.applied = (context.applied || 0) + 1;
      Object.assign(state, {
        username: value.username, role: value.role, stored: value.stored,
        breakGlass: !!value.break_glass, perms: new Set(value.permissions),
      });
    },
    showLogin: () => {
      context.signedOut = true;
      state.source?.close();
      state.source = null;
      state.pollAgain = false;
    },
    refresh: async () => { context.refreshed = (context.refreshed || 0) + 1; },
    renderAgents() {}, renderStats() {}, loadSessions() {}, boardActivity() {}, filesActivity() {},
    onActivity() {}, agentColor() {}, renderEmbeddingStatus() {}, loadEmbeddings() {},
  };
  vm.createContext(context);
  vm.runInContext(controller, context);
  context.connectStream();
  state.source.emit("open");
  return { context, state, requests, session, pulse, listeners, setTime: (value) => { now = value; } };
}

test("healthy SSE keeps the 30-second session check without a data poll", async () => {
  const f = fixture();
  f.setTime(30000);
  f.state.source.emit("stats");
  await f.context.fallbackPoll();
  assert.deepEqual(f.requests, ["/admin/api/session"]);
});

test("healthy SSE reconciles data after five minutes", async () => {
  const f = fixture();
  f.setTime(300000);
  f.state.source.emit("stats");
  await f.context.fallbackPoll();
  assert.equal(f.requests.filter((url) => url.endsWith("/pulse")).length, 1);
  assert.equal(f.state.lastPulseAt, 300000);
});

test("disconnected and silent streams fall back to the data poll", async () => {
  for (const disconnected of [true, false]) {
    const f = fixture();
    if (disconnected) f.state.source.emit("error");
    f.setTime(disconnected ? 30000 : 61000);
    await f.context.fallbackPoll();
    assert(f.requests.includes("/admin/api/pulse"));
  }
});

test("address-invalidated sessions close the stream and return to sign-in", async () => {
  const f = fixture();
  const old = f.state.source;
  f.session.authenticated = false;
  f.session.signed_out = "address";
  await f.context.fallbackPoll();
  assert.equal(f.context.signedOut, true);
  assert.equal(old.closed, true);
  assert.deepEqual(f.requests, ["/admin/api/session"]);
});

test("permission changes reopen the stream with the new session", async () => {
  const f = fixture();
  const old = f.state.source;
  f.session.permissions = ["agents"];
  await f.context.fallbackPoll();
  await drain();
  assert.equal(f.context.applied, 1);
  assert.equal(old.closed, true);
  assert.notEqual(f.state.source, old);
  assert(f.state.perms.has("agents"));
});

test("reconnection catches up immediately", async () => {
  const f = fixture();
  f.state.source.emit("error");
  f.state.source.emit("open");
  await drain();
  assert(f.requests.includes("/admin/api/pulse"));
});

test("hidden tabs pause polling and reconcile when visible again", async () => {
  const f = fixture();
  f.context.document.hidden = true;
  await f.context.fallbackPoll();
  assert.equal(f.requests.length, 0);
  f.context.document.hidden = false;
  f.listeners.get("visibilitychange")();
  await drain();
  assert(f.requests.includes("/admin/api/pulse"));
});

test("polls do not overlap and a forced catch-up is retained", async () => {
  const f = fixture();
  let finish;
  const held = new Promise((resolve) => { finish = resolve; });
  let intercepted = false;
  f.context.intercept = async (url) => {
    if (!intercepted && url.endsWith("/session")) {
      intercepted = true;
      await held;
    }
  };
  const first = f.context.fallbackPoll();
  await f.context.fallbackPoll(true);
  assert.deepEqual(f.requests, ["/admin/api/session"]);
  finish();
  await first;
  await drain();
  assert.equal(f.requests.filter((url) => url.endsWith("/pulse")).length, 1);
  assert.equal(f.state.polling, false);
});

test("a response for an old stream cannot sign out a new session", async () => {
  const f = fixture();
  let finish;
  f.context.intercept = (url) => url.endsWith("/session")
    ? new Promise((resolve) => { finish = resolve; }) : undefined;
  const pending = f.context.fallbackPoll();
  f.context.connectStream();
  finish({ ok: true, json: async () => ({ authenticated: false }) });
  await pending;
  assert.equal(f.context.signedOut, undefined);
  assert.notEqual(f.state.source, null);
});

test("a new server build reloads without a redundant pulse", async () => {
  const f = fixture();
  f.session.build = "build-two";
  await f.context.fallbackPoll();
  assert.equal(f.context.reloaded, true);
  assert.equal(f.context.savedGraph, 1);
  assert.deepEqual(f.requests, ["/admin/api/session"]);
});

test("reconnect reconciles activity even at the same brain version", async () => {
  const f = fixture();
  const requested = f.context.api;
  let catchUp;
  f.context.api = (path, options) => {
    if (path.endsWith("/pulse")) catchUp = options?.headers?.["X-Lore-Catch-Up"];
    return requested(path, options);
  };
  f.pulse.activity = [{ id: 2 }, { id: 1 }];
  let received;
  f.context.reconcileFeed = (rows) => { received = rows; };
  f.state.source.emit("error");
  f.state.source.emit("open");
  await drain();
  assert.equal(catchUp, "1");
  assert.deepEqual(received, f.pulse.activity);
  assert.equal(f.context.refreshed, undefined);
});
