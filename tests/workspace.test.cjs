// Run with node --test tests/workspace.test.cjs.
const test = require("node:test");
const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");
const vm = require("node:vm");
const { orbitContext, workspaceHistory, waitingMessages, createGatewayInbox } = require("../assets/bento.js");

test("Orbit follows the claimant and limits related memories to the active agent and project", () => {
  const tasks = [
    { id: 9, status: "open", assignee: "a", project: "other" },
    { id: 8, status: "claimed", assignee: "a", claimed_by: "b", project: "other" },
    { id: 7, status: "done", assignee: "a", project: "p" },
    { id: 6, status: "claimed", claimed_by: "a", project: "p" },
  ];
  const neurons = [4, 5, 3, 2, 1].map(id => ({ id, agent: "a", project: "p", created_at: "2026-01-0" + (6 - id) }));
  neurons.push({ id: 6, agent: "b", project: "p" }, { id: 7, agent: "a", project: "other" });
  const result = orbitContext("a", "", tasks, neurons);
  assert.equal(result.task, tasks[3]);
  assert.deepEqual(result.memories.map(n => n.id), [1, 2, 3, 4]);
  assert.equal(neurons[0].id, 4);
  assert.deepEqual(orbitContext("a", "other", tasks, neurons), { task: tasks[0], memories: [neurons[6]] });
  assert.equal(orbitContext("b", "", tasks, neurons).task, tasks[1]);
  assert.deepEqual(orbitContext("c", "", tasks, neurons), { task: null, memories: [] });
  assert.equal(orbitContext("", "other", tasks, neurons).task, null);
});

test("the bell keeps unread messages and undelivered handoffs in board order", () => {
  const messages = [
    { id: 4, kind: "message", read_by: [] },
    { id: 3, kind: "message", read_by: ["reader"] },
    { id: 2, kind: "handoff", delivered_at: null, read_by: [] },
    { id: 1, kind: "handoff", delivered_at: "2026-01-01", read_by: [] },
  ];
  assert.deepEqual(waitingMessages(messages).map(m => m.id), [4, 2]);
  assert.deepEqual(waitingMessages([]), []);
});

test("a session change discards the old Gateway inbox even during a response", async () => {
  let manager = true, finish, signal;
  const inbox = createGatewayInbox(async (path, options) => {
    assert.equal(path, "/admin/api/gateway/notifications");
    signal = options.signal;
    return { ok: true, json: () => new Promise(resolve => { finish = resolve; }) };
  }, () => manager, () => {});
  const pending = inbox.load();
  await Promise.resolve();
  manager = false;
  inbox.reset();
  finish([{ id: "old" }]);
  await pending;
  assert.equal(signal.aborted, true);
  assert.equal(inbox.items, null);
  await inbox.load();
  assert.equal(signal.aborted, true);
});

test("a Gateway action supersedes polling and only revocation clears cached requests on failure", async () => {
  const calls = [];
  const inbox = createGatewayInbox(() => new Promise(resolve => calls.push(resolve)), () => true, () => {});
  const poll = inbox.load();
  await inbox.load();
  assert.equal(calls.length, 1);
  const afterAction = inbox.load(true);
  calls[1]({ ok: true, json: async () => [{ id: "new" }] });
  await afterAction;
  calls[0]({ ok: true, json: async () => [{ id: "stale" }] });
  await poll;
  assert.deepEqual(inbox.items, [{ id: "new" }]);
  const failure = inbox.load();
  calls[2]({ ok: false, status: 503 });
  await failure;
  assert.equal(inbox.failed, true);
  assert.deepEqual(inbox.items, [{ id: "new" }]);
  const revoked = inbox.load();
  calls[3]({ ok: false, status: 403 });
  await revoked;
  assert.deepEqual(inbox.items, []);
});

test("dashboard history uses UTC dates, distinct authors and both ends of a link", () => {
  const created_at = "2026-01-01T00:03:00Z";
  const brain = {
    activity: [["2025-12-31", 32], ["2026-01-01", 5]],
    neurons: [
      { id: 1, agent: "a", created_at: "2025-12-31T23:59:00Z" },
      { id: 2, agent: "a", created_at },
      { id: 3, agent: "a", created_at },
      { id: 4, agent: "b", created_at },
    ],
    synapses: [{ source: 1, target: 2 }, { source: 4, target: 1 }, { source: 1, target: 77 }],
  };
  const rows = workspaceHistory(brain, [{ created_at }], Date.parse(created_at));
  assert.deepEqual(rows.memories.slice(-2), [32, 5]);
  assert.deepEqual(rows.links.slice(-2), [0, 2]);
  assert.deepEqual(rows.online.slice(-2), [1, 2]);
  assert.deepEqual(rows.tasks.slice(-2), [0, 1]);
});

test("empty workspaces show no invented historical data", () => {
  const history = workspaceHistory({ activity: [], neurons: [], synapses: [] }, []);
  for (const values of Object.values(history)) assert.deepEqual(values, Array(30).fill(0));
});

// Exercise the same 2D layout and camera code used by the page without
// creating a canvas, loading WebGL or scheduling frames.
const source = readFileSync(join(__dirname, "../assets/admin.js"), "utf8").replaceAll("\r\n", "\n");
const flat = source.slice(source.indexOf("class FlatGraph {"), source.indexOf("class Graph3D {"));
const zoom = source.slice(source.indexOf("const GRAPH_ZOOM_STEP"), source.indexOf("class FlatGraph {"));
const Graph = vm.runInNewContext(zoom + flat.slice(0, flat.indexOf("\n}\n") + 3) + "\nFlatGraph", {
  REDUCED_MOTION: true, performance, cancelAnimationFrame() {},
});

function fixture(count, width = 360, height = 310) {
  const graph = Object.create(Graph.prototype);
  const nodes = [];
  for (let i = 1; i <= count; i++) {
    nodes.push({ key: "p:" + i, kind: "hub", members: 1 });
    nodes.push({ key: "n:" + i, kind: "neuron", hub: "p:" + i, data: { id: i }, baseRadius: 3.4 });
  }
  nodes.push({ key: "a:1", kind: "agent" });
  Object.assign(graph, { width, height, byId: new Map(), rings: [], beams: [] });
  graph.setData(nodes, []);
  return graph;
}

test("Orbit centres the agent and keeps the project and its label clickable after a refresh", () => {
  const graph = fixture(4, 800, 580);
  graph.byId.get("a:1").name = "1";
  graph.byId.get("n:3").data.agent = "1";
  graph.orbitAgent = "1";
  graph.layout();
  assert.equal(graph.orbitNode, graph.byId.get("a:1"));
  assert.equal(graph.orbitNode.x, 400);
  assert.equal(graph.orbitNode.y, 277);
  const before = graph.toScreen(graph.byId.get("n:3"));
  graph.setData([{ key: "n:5", kind: "neuron", hub: "p:3", data: { id: 5 }, baseRadius: 3 }, ...graph.nodes], []);
  const hub = graph.byId.get("p:3");
  assert.equal(hub.authored[0], graph.byId.get("n:3"));
  assert.equal(graph.links.length, 0);
  assert.deepEqual(graph.toScreen(graph.byId.get("n:3")), before);
  assert.ok(Number.isFinite(graph.byId.get("n:5").x));
  const { x, y } = graph.toScreen(hub);
  assert.equal(graph.nodeAt(x, y), hub);
  graph.orbitLabels = [{ left: hub.x - 20, right: hub.x + 20, y: hub.y + 19, node: hub }];
  assert.equal(graph.nodeAt(x, y + 19 * graph.view.k), hub);
  graph.orbitAgent = "";
  graph.layout();
  assert.equal(graph.orbitNode, null);
  assert.equal(graph.orbitLabels, null);
});

test("hundreds of projects stay scattered around the agent without shrinking the main clouds", () => {
  for (const [width, height] of [[364, 345], [740, 385], [1220, 720]]) {
    const graph = fixture(260, width, height);
    graph.byId.get("a:1").name = "1";
    graph.orbitAgent = "1";
    const nodes = [...graph.nodes];
    for (let id = 261; id <= 1200; id++) {
      const hub = "p:" + (1 + id % 4);
      graph.byId.get(hub).members++;
      nodes.push({ key: "n:" + id, kind: "neuron", hub, data: { id, agent: "1" }, baseRadius: 3 });
    }
    graph.setData(nodes, []);
    const hubs = graph.nodes.filter(n => n.kind === "hub");
    assert.equal(hubs.filter(n => !n.minor).length, 4);
    assert.equal(graph.links.length, 0);
    assert.ok(new Set(hubs.map(n => Math.round(n.y))).size > 90, "projects should not line up in rows");
    const center = graph.orbitNode;
    assert.ok(center.radius >= 9);
    assert.ok(hubs.every(n => Math.hypot(n.x - center.x, n.y - center.y) > center.radius * 2));
    for (const hub of hubs.slice(0, 4)) {
      const cloud = graph.nodes.filter(n => n.hub === hub.key);
      const xs = cloud.map(n => n.x), ys = cloud.map(n => n.y);
      assert.ok(Math.max(...xs) - Math.min(...xs) > width * .22);
      assert.ok(Math.max(...ys) - Math.min(...ys) > height * .24);
    }
    const before = graph.nodes.map(n => [n.x, n.y]);
    graph.layout();
    assert.deepEqual(graph.nodes.map(n => [n.x, n.y]), before);
  }
});

test("projects, agents and memories fit a small stage and a wide stage", () => {
  for (const count of [0, 1, 2, 3, 4, 5, 6, 41, 120]) {
    for (const [width, height] of [[320, 300], [940, 480]]) {
      const graph = fixture(count, width, height);
      for (const node of graph.nodes) {
        assert.ok(node.radius > 0 && node.x > 0 && node.x < width && node.y > 0 && node.y < height);
        if (node.kind === "hub") assert.equal(graph.nodeAt(node.x, node.y), node);
      }
    }
  }
});

test("refresh preserves per-entry offsets and reduced motion centres immediately", () => {
  const graph = fixture(5, 840, 450);
  const before = graph.toScreen(graph.byId.get("n:3"));
  graph.setData([...graph.nodes, { key: "n:6", kind: "neuron", hub: "p:3", data: { id: 6 }, baseRadius: 3 }], []);
  const node = graph.byId.get("n:3");
  assert.deepEqual(graph.toScreen(node), before);
  graph.centerOn(node);
  assert.equal(graph.toScreen(node).x, 420);
  assert.equal(graph.toScreen(node).y, 225);
  graph.fit();
  assert.deepEqual(graph.toScreen(node), before);
});

test("zoom starts a step closer, then follows the account and mode across reloads", () => {
  const storage = new Map();
  function reload() {
    return vm.runInNewContext(zoom + "\n({ loadGraphZoom, saveGraphZoom, graphZoom, GRAPH_ZOOM_STEP })", {
      localStorage: { getItem: key => storage.get(key), setItem: (key, value) => storage.set(key, value) },
    });
  }
  const first = reload();
  first.loadGraphZoom("one");
  assert.equal(first.graphZoom.flat, 1.25);
  assert.equal(first.graphZoom.space, first.GRAPH_ZOOM_STEP);
  first.saveGraphZoom({ view: { k: 2.75 } });
  first.saveGraphZoom({ fitDist: 600, camera: { dist: 200 } });
  const next = reload();
  next.loadGraphZoom("two");
  assert.equal(next.graphZoom.flat, 1.25);
  next.saveGraphZoom({ view: { k: 1 } });
  next.loadGraphZoom("one");
  assert.equal(next.graphZoom.flat, 2.75);
  assert.equal(next.graphZoom.space, 3);
  next.saveGraphZoom({ camera: {} }, true);
  next.loadGraphZoom("two");
  assert.equal(next.graphZoom.flat, 1);
  next.loadGraphZoom("one");
  assert.equal(next.graphZoom.space, 1);
  assert.equal(next.graphZoom.flat, 2.75);
});

test("zoom ignores invalid storage and works in private mode", () => {
  for (const value of ["NaN", "Infinity", "-5", "0", ""]) {
    const prefs = vm.runInNewContext(zoom + "\nloadGraphZoom('test'); graphZoom", {
      localStorage: { getItem: () => value },
    });
    assert.equal(prefs.flat, 1.25);
    assert.equal(prefs.space, 1.25);
  }
  const scale = vm.runInNewContext(zoom +
    "\nloadGraphZoom('test'); saveGraphZoom({ view: { k: 2 } }); graphZoom.flat");
  assert.equal(scale, 2);
});

// A fresh VM shares only browser storage with the previous page.
function graphPage(storage, username, search = "") {
  const space = source.slice(source.indexOf("class Graph3D {"), source.indexOf("function createGraph("));
  const modes = source.slice(source.indexOf("const GRAPH_MODE_KEY"), source.indexOf("// The Galaxy (galaxy.js"));
  const swap = source.slice(source.indexOf("function switchGraph("), source.indexOf('$("graph-mode").addEventListener'));
  return vm.runInNewContext(zoom + flat.slice(0, flat.indexOf("\n}\n") + 3) + space + modes + swap +
    "\nloadGraphZoom(username); ({ FlatGraph, Graph3D, saveGraphZoom, switchGraph, wantedGraphMode })", {
    username, URLSearchParams, URL, location: { search, href: "https://example.org/admin" },
    graph: { mode: "2d" }, performance, cancelAnimationFrame() {},
    FOV: 0.8, FIT_CLOSER: 1.2, SPIN: 0.055, REDUCED_MOTION: false,
    localStorage: { getItem: key => storage.get(key), setItem: (key, value) => storage.set(key, value) },
  });
}

function dragCamera(g, dx, dy, shiftKey = false) {
  const events = {};
  g.canvas = {
    addEventListener(name, fn) { events[name] = fn; },
    setPointerCapture() {}, classList: { add() {}, remove() {} },
  };
  g.nodeAt = () => null;
  g.pointer = {};
  g.bind();
  events.pointerdown({ clientX: 0, clientY: 0, shiftKey });
  events.pointermove({ clientX: dx, clientY: dy });
  events.pointerup({ type: "pointerup" });
}

test("2D drag survives a reload and scales with the stage, isolated by account", () => {
  const storage = new Map([["lore.graph.zoom.one.flat", "2"]]);
  function open(user, width, height) {
    const page = graphPage(storage, user);
    const g = Object.assign(Object.create(page.FlatGraph.prototype), { width, height });
    g.fit();
    return g;
  }
  dragCamera(open("one", 400, 300), 70, -30);
  const next = open("one", 800, 600);
  assert.deepEqual([next.view.k, next.view.x, next.view.y], [2, -260, -360]);
  assert.equal(open("two", 800, 600).view.x, -100);
  storage.set("lore.graph.pose.one.flat", "{");
  assert.equal(open("one", 800, 600).view.x, -400);
});

test("3D keeps manual rotation, pan and zoom through reload and layout changes until reset", () => {
  const storage = new Map([["lore.graph.zoom.one.space", "2"]]);
  function open() {
    const page = graphPage(storage, "one");
    const g = Object.assign(Object.create(page.Graph3D.prototype), {
      width: 800, height: 600, radius: 200, center: [10, 20, 30],
      camera: { target: new Float32Array(3), yaw: 0.6, pitch: 0.22 },
      freeArea: () => ({ x: 0, y: 0, w: 800, h: 600 }),
      right: [1, 0, 0], up: [0, 1, 0], invalidate() {}, pointer: {},
      spin: 1, lastInteraction: 0, synapses: [], beams: [], rings: [],
    });
    g.fit(true);
    return { page, g };
  }
  const first = open().g;
  dragCamera(first, 60, -20, true);
  dragCamera(first, 50, 30);
  const { page, g } = open();
  assert.deepEqual([...g.camera.target], [...first.camera.target]);
  assert.ok(g.camera.target[0] < 10 && g.camera.target[1] < 20);
  g.radius *= 2;
  g.center = [20, 40, 60];
  g.fit(false);
  g.advance(10000, 1);
  assert.deepEqual([...g.camera.target], [...first.camera.target].map(v => 2 * v));
  assert.equal(g.camera.dist, g.fitDist / 2);
  assert.equal(g.camera.yaw, 0.3);
  assert.equal(g.camera.pitch, 0.4);
  page.saveGraphZoom(g, true);
  const reset = open().g;
  assert.equal(reset.camera.dist, reset.fitDist);
  assert.deepEqual([...reset.camera.target], reset.center);
  reset.advance(10000, 1);
  assert.ok(reset.camera.yaw > 0.6);
});

test("explicit 2D selection overrides a legacy 3D preference even on a fallback canvas", () => {
  const storage = new Map([["lore.graph.mode", "3d"]]);
  const first = graphPage(storage, "one");
  assert.equal(first.wantedGraphMode(), "3d");
  first.switchGraph("2d", true);
  assert.equal(graphPage(storage, "one").wantedGraphMode(), "2d");
  assert.equal(graphPage(storage, "two").wantedGraphMode(), "3d");
  assert.equal(graphPage(storage, "one", "?graph=3d").wantedGraphMode(), "3d");
});

test("a pinch saves its final midpoint and scale together, and recenter clears both", () => {
  const storage = new Map([["lore.graph.zoom.one.flat", "1"]]);
  const page = graphPage(storage, "one");
  const events = {};
  const g = Object.assign(Object.create(page.FlatGraph.prototype), {
    width: 400, height: 300, pointer: {}, nodeAt: () => null,
    canvas: {
      addEventListener(name, fn) { events[name] = fn; },
      setPointerCapture() {}, classList: { add() {}, remove() {} },
      getBoundingClientRect: () => ({ left: 20, top: 30 }),
    },
  });
  g.fit();
  g.bind();
  const finger = (pointerId, clientX) => ({ pointerType: "touch", pointerId, clientX, clientY: 130 });
  events.pointerdown(finger(1, 120));
  events.pointerdown(finger(2, 220));
  events.pointermove(finger(2, 320));
  events.pointerup(finger(2, 320));
  events.pointerup(finger(1, 120));
  function restored() {
    const fresh = graphPage(storage, "one");
    const graph = Object.assign(Object.create(fresh.FlatGraph.prototype), { width: 400, height: 300 });
    graph.fit();
    return [graph.view.k, graph.view.x, graph.view.y];
  }
  assert.deepEqual(restored(), [2, -100, -100]);
  page.saveGraphZoom(g, true);
  assert.deepEqual(restored(), [1, 0, 0]);
});
