// Run with node --test tests/workspace.test.cjs.
const test = require("node:test");
const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");
const vm = require("node:vm");
const { workspaceHistory } = require("../assets/bento.js");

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
const source = readFileSync(join(__dirname, "../assets/admin.js"), "utf8");
const flat = source.slice(source.indexOf("class FlatGraph {"), source.indexOf("class Graph3D {"));
const Graph = vm.runInNewContext(flat.slice(0, flat.indexOf("\n}\n") + 3) + "\nFlatGraph", {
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
