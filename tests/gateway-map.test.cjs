// Small geometry and rendering-lifecycle checks; no browser, Rust build, or live peers.
const assert = require("node:assert/strict");
const test = require("node:test");
const { sceneNodes, previewGraph, projectPoint, viewportPoint, pickNode, createFrameLoop } = require("../assets/gateway-map.js");

test("only supplied, visible Lore records become previews; extra fields are discarded", () => {
  assert.deepEqual(sceneNodes([]), []);
  const input = [
    { alias: "My Lore", memories: 120, projects: 4, own: true, fingerprint: "not-for-map", records: ["private"] },
    { alias: "Friend's Lore", memories: 65, projects: 2, own: false, url: "not-for-map", permission: "not-for-map" },
  ];
  const nodes = sceneNodes(input);
  assert.equal(nodes.length, 2);
  assert.deepEqual(nodes.map(({ alias, memories, projects, own }) => ({ alias, memories, projects, own })),
    input.map(({ alias, memories, projects, own }) => ({ alias, memories, projects, own })));
  assert.deepEqual(nodes[0].position, [0, 0, 0]);
  assert.notDeepEqual(nodes[1].position, [0, 0, 0]);
  for (const node of nodes) {
    assert.equal("fingerprint" in node, false);
    assert.equal("records" in node, false);
    assert.equal("url" in node, false);
    assert.equal("permission" in node, false);
  }
});

test("unknown counts stay unavailable rather than becoming zero", () => {
  for (const value of ["", " ", null, undefined, "unknown", -1, 0.2, Infinity, true, 4294967296]) {
    const node = sceneNodes([{ alias: "Lore", memories: value, projects: value }])[0];
    assert.equal(node.memories, null, String(value));
    assert.equal(node.projects, null, String(value));
  }
  assert.equal(sceneNodes([{ alias: "Empty", memories: "0", projects: 0 }])[0].memories, 0);
  assert.equal(sceneNodes([{ alias: "Large", memories: 4294967295, projects: "2" }])[0].memories, 4294967295);
});

test("previews use synthetic clusters scaled by both counts", () => {
  assert.deepEqual(previewGraph(null, null), { hubs: [], dots: [] });
  const small = previewGraph(5, 1);
  const large = previewGraph(2525, 347);
  assert.deepEqual(large, previewGraph(2525, 347));
  assert.ok(small.hubs.length < large.hubs.length && small.dots.length < large.dots.length);
  assert.equal(previewGraph(0, 4).dots.length, 0);
  assert.equal(previewGraph(10, 0).dots.every((dot) => dot.hub === null), true);
  for (const dot of large.dots) {
    assert.ok(large.hubs[dot.hub]);
    assert.ok(Math.hypot(dot.x, dot.y) <= 1);
  }
  const max = previewGraph(4294967295, 4294967295);
  assert.equal(max.hubs.length, 10);
  assert.equal(max.dots.length, 54);
});

test("all real peers have deterministic finite positions and bounded preview sizes", () => {
  const records = [{ alias: "Local", own: true, memories: 45, projects: 2 },
    ...Array.from({ length: 150 }, (_, i) => ({ alias: `Visible ${i}`, memories: i * 100000, projects: i }))];
  const first = sceneNodes(records), again = sceneNodes(records);
  assert.deepEqual(first, again);
  assert.equal(new Set(first.map(({ key }) => key)).size, records.length);
  assert.equal(new Set(first.map(({ position }) => position.join(","))).size, records.length);
  for (const node of first) {
    assert.ok(node.position.every(Number.isFinite));
    assert.ok(node.radius > 0 && node.radius <= 97);
  }
});

test("3D projection responds to depth, rotation and the actual panel viewport", () => {
  const camera = { yaw: 0, pitch: 0, distance: 600, zoom: 1, target: [0, 0, 0] };
  const center = projectPoint([0, 0, 0], camera, 800, 400);
  assert.equal(center.x, 400);
  assert.equal(center.y, 200);
  const near = projectPoint([100, 0, 100], camera, 800, 400);
  const far = projectPoint([100, 0, -100], camera, 800, 400);
  assert.ok(near.scale > far.scale);
  assert.ok(near.x > far.x);
  const rotated = projectPoint([100, 0, 0], { ...camera, yaw: Math.PI / 2 }, 800, 400);
  assert.ok(Math.abs(rotated.x - 400) < 0.001);
  assert.equal(projectPoint([0, 0, 0], camera, 0, 400), null);
  assert.equal(projectPoint([0, 0, 700], camera, 800, 400), null);
  const focused = projectPoint([100, 20, 30], { ...camera, target: [100, 20, 30] }, 320, 360);
  assert.equal(focused.x, 160);
  assert.equal(focused.y, 180);
});

test("pointer positions account for panel offsets and CSS scaling", () => {
  assert.deepEqual(viewportPoint(250, 125, { left: 100, top: 50, width: 300, height: 150 }, 600, 300),
    { x: 300, y: 150 });
  assert.equal(viewportPoint(0, 0, { left: 0, top: 0, width: 0, height: 0 }, 600, 300), null);
});

test("overlapping spheres select the nearest visible Lore, with touch padding", () => {
  const far = { index: 0, x: 100, y: 100, depth: 700, radius: 30 };
  const near = { index: 1, x: 100, y: 100, depth: 300, radius: 20 };
  assert.equal(pickNode([near, far], 100, 100), near);
  assert.equal(pickNode([far, near], 100, 100), near);
  assert.equal(pickNode([near], 128, 100), null);
  assert.equal(pickNode([near], 128, 100, 8), near);
  assert.equal(pickNode([], 0, 0), null);
});

function frames(animate) {
  let next = 0;
  const queued = new Map(), painted = [];
  const loop = createFrameLoop({
    requestFrame: (callback) => { queued.set(++next, callback); return next; },
    cancelFrame: (id) => queued.delete(id),
    paint: (...args) => painted.push(args), animate,
  });
  function tick(time) {
    const [id, callback] = queued.entries().next().value;
    queued.delete(id); callback(time);
  }
  return { loop, queued, painted, tick };
}

test("paused or reduced-motion maps paint on demand without an idle animation loop", () => {
  const f = frames(() => false);
  f.loop.invalidate(); f.loop.invalidate();
  assert.equal(f.queued.size, 1);
  f.tick(10);
  assert.equal(f.queued.size, 0);
  f.loop.invalidate(); f.tick(20);
  assert.equal(f.painted.length, 2);
});

test("hidden maps stop rendering and resume without a large rotation jump", () => {
  const f = frames(() => true);
  f.loop.invalidate(); f.tick(10);
  assert.equal(f.queued.size, 1);
  f.loop.setActive(false);
  assert.equal(f.queued.size, 0);
  f.loop.invalidate();
  assert.equal(f.queued.size, 0);
  f.loop.setActive(true); f.tick(60000);
  assert.equal(f.painted.at(-1)[1], 0);
  f.tick(70000);
  assert.equal(f.painted.at(-1)[1], 50);
});

test("closing or replacing a map cancels rendering, including a late canceled callback", () => {
  const f = frames(() => true);
  f.loop.invalidate();
  const late = [...f.queued.values()][0];
  f.loop.destroy();
  assert.equal(f.queued.size, 0);
  late(100);
  f.loop.invalidate(); f.loop.setActive(true);
  assert.equal(f.painted.length, 0);
  assert.equal(f.queued.size, 0);
});
