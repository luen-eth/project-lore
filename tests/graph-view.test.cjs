// Drawing continuity across reloads and live graph updates. No server needed.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const test = require("node:test");
const source = fs.readFileSync(path.join(__dirname, "../assets/admin.js"), "utf8");
const helpers = source.slice(source.indexOf("const GRAPH_VIEW_KEY"), source.indexOf("/* Default canvas view"));
const flat = source.slice(source.indexOf("class FlatGraph"), source.indexOf("/* ---------- Graph in 3D"));
const space = source.slice(source.indexOf("class Graph3D"), source.indexOf("/* The 3D view (WebGL) unless 2D is asked"));
assert(helpers.includes("function readGraphView") && flat.includes("setData(") && space.includes("setData("));

function fixture() {
  const storage = new Map();
  const ctx = vm.createContext({
    state: { username: "ada", decorative: false, brain: {}, version: "store:4:2026-12-16" },
    sessionStorage: {
      getItem: (key) => storage.get(key) || null,
      setItem: (key, value) => storage.set(key, value),
      removeItem: (key) => storage.delete(key),
    },
    graph: null,
    graphZoom: { flat: 1.25, space: 1.25 },
    cancelAnimationFrame() {},
    LINK_CODE: { hub: 1, synapse: 2, agent: 3 },
    KIND_CODE: { hub: 1, neuron: 2, agent: 3 },
    Float32Array, Int32Array, Uint8Array,
  });
  vm.runInContext(helpers + "\n" + flat + "\n" + space + "\nthis.Flat = FlatGraph; this.Space = Graph3D;", ctx);
  return { ctx, storage };
}
const p = (key, members = 1) => ({ key, kind: "hub", members });
const n = (key, hub, id) => ({ key, kind: "neuron", hub, baseRadius: 3, data: { id }, phase: 0 });

test("3D drawing is scoped to the authenticated username and database epoch", () => {
  const { ctx, storage } = fixture();
  ctx.graph = {
    ready: true, width: 1200, height: 800, touched: true, settling: false,
    nodes: [{ key: "p:secret-project", i: 0 }, { key: "n:42", i: 1 }],
    pos: new Float32Array([10, 20, 30, 40, 50, 60]),
    camera: { yaw: .7, pitch: .3, dist: 400, target: [1, 2, 3], shiftX: .1, shiftY: 0 },
  };
  ctx.saveGraphView();
  const raw = [...storage.values()][0];
  assert(!raw.includes("secret-project"));
  assert(!raw.includes("n:42"));
  const snapshot = ctx.readGraphView("ada", "store:5:2026-12-16", "3d");
  assert(snapshot);
  assert.equal(snapshot.unchanged, false);
  assert.deepEqual(Array.from(snapshot.positions.get(ctx.graphViewNodeKey("n:42"))), [40, 50, 60]);
  assert.equal(ctx.readGraphView("ada", "new-store:4:2026-12-16", "3d"), null);
  assert.equal(storage.size, 0);
  ctx.saveGraphView();
  assert.equal(ctx.readGraphView("other", ctx.state.version, "3d"), null);
  assert.equal(storage.size, 0);
});

test("malformed or inaccessible tab storage never prevents graph loading", () => {
  const { ctx, storage } = fixture();
  storage.set("lore.graph.view.v1", "{");
  assert.equal(ctx.readGraphView("ada", ctx.state.version, "3d"), null);
  ctx.sessionStorage.getItem = () => { throw Error("storage denied"); };
  assert.equal(ctx.readGraphView("ada", ctx.state.version, "3d"), null);
});

function flatGraph(ctx, width = 1000, height = 800) {
  const g = Object.create(ctx.Flat.prototype);
  Object.assign(g, {
    width, height, ready: true, nodes: [], byId: new Map(), links: [], neighbours: new Map(),
    agentHubs: new Map(), rings: [], beams: [], pulses: [], selected: null, hover: null,
    view: { k: 1, x: 0, y: 0 },
  });
  return g;
}
test("2D live refresh keeps manually moved nodes and the camera when ranks swap", () => {
  const { ctx } = fixture();
  const g = flatGraph(ctx);
  const nodes = [p("p:a", 2), p("p:b"), n("n:1", "p:a", 1)];
  const links = [{ source: "p:a", target: "n:1", kind: "hub" }];
  g.setData(nodes, links);
  g.byId.get("p:a").x += 75;
  g.byId.get("n:1").y += 17;
  const before = [g.byId.get("p:a").x, g.byId.get("n:1").y];
  g.view = { k: 2, x: -280, y: -150 };
  g.setData([p("p:b", 3), p("p:a", 2), n("n:1", "p:a", 1), n("n:2", "p:a", 2)], links, { fireNew: true });
  assert.deepEqual([g.byId.get("p:a").x, g.byId.get("n:1").y], before);
  assert.deepEqual(g.view, { k: 2, x: -280, y: -150 });
  assert(g.byId.has("n:2"));
});

test("2D saved drawing and camera are restored proportionally at a new viewport", () => {
  const { ctx } = fixture();
  const nodes = [p("p:a"), n("n:1", "p:a", 1)];
  let g = flatGraph(ctx, 1000, 800);
  g.setData(nodes, []);
  g.byId.get("p:a").x = 250;
  g.byId.get("p:a").y = 200;
  g.view = { k: 2, x: -200, y: -160 };
  g.touched = true;
  ctx.graph = g;
  ctx.saveGraphView();
  const snapshot = ctx.readGraphView("ada", ctx.state.version, "2d");
  g = flatGraph(ctx, 2000, 1600);
  g.setData(nodes, [], { snapshot });
  assert.equal(g.byId.get("p:a").x, 500);
  assert.equal(g.byId.get("p:a").y, 400);
  assert.equal(g.view.k, 2);
  assert.equal(g.view.x, -400);
  assert.equal(g.view.y, -320);
  assert.equal(g.touched, true);
});

test("3D saved nodes enter the worker as a continuation, not a new random layout", () => {
  const { ctx } = fixture();
  const nodes = [p("p:a"), n("n:1", "p:a", 1)];
  const sent = [];
  const g = Object.create(ctx.Space.prototype);
  Object.assign(g, {
    ready: false, nodes: [], byId: new Map(), pos: new Float32Array(0), linkA: new Int32Array(0),
    rings: [], beams: [], pointer: {}, generation: 0, touched: false,
    camera: { target: new Float32Array(3) },
    uploadStatic() {}, buildLabels() {}, bounds() {}, fit() {}, invalidate() {},
    worker: { postMessage: (message) => sent.push(message) },
  });
  const positions = new Map([[ctx.graphViewNodeKey("p:a"), [100, 200, 300]], [ctx.graphViewNodeKey("n:1"), [110, 210, 310]]]);
  const snapshot = { positions, camera: [.8, .2, 450, 1, 2, 3, .1, 0], touched: true, unchanged: true, settled: true };
  g.setData(nodes, [{ source: "p:a", target: "n:1", kind: "hub" }], { snapshot });
  assert.deepEqual(Array.from(g.pos), [100, 200, 300, 110, 210, 310]);
  assert.equal(sent[0].update, true);
  assert.equal(sent[0].warmup, 0);
  assert.equal(sent[0].alpha, 0);
  assert.deepEqual(Array.from(sent[0].known), [1, 1]);
  assert.equal(g.camera.dist, 450);
  assert.deepEqual(Array.from(g.camera.target), [1, 2, 3]);
  assert.equal(g.touched, true);
});
