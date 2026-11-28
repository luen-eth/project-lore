"use strict";

/* project-lore admin view: the memory graph's force layout, in 3D, off the
   page's main thread. The page sends the nodes and links once per data
   change; this worker moves them until the layout settles and sends the
   positions back in transferable Float32Arrays (two of them circulate, so
   nothing is allocated per tick). No dependencies. */

const NEURON = 0, HUB = 1, AGENT = 2;
const LINK_HUB = 0, LINK_SYNAPSE = 1, LINK_AGENT = 2;
const CUTOFF = 240; // repulsion reach; a grid of this cell size finds the pairs
const SETTLED = 0.02; // below this alpha the layout stops
const DECAY = 0.986;
const TICK_MS = 16;
const AGENT_SHELL = 300;

let count = 0;
let pos = new Float32Array(0), vel = new Float32Array(0);
let group = new Int32Array(0);
let kind = new Uint8Array(0), fixed = new Uint8Array(0), members = new Float32Array(0);
let linkA = new Int32Array(0), linkB = new Int32Array(0), linkKind = new Uint8Array(0), linkStrength = new Float32Array(0);
let hubs = new Int32Array(0), agents = new Int32Array(0);
let alpha = 0;
let paused = false, timer = 0, generation = 0;
// Buffers the page has handed back, ready to carry positions again.
const spare = [];
let owed = false; // the latest positions still have to reach the page

// The spatial grid, reused between ticks.
let cellOf = new Int32Array(0), cellStart = new Int32Array(0), cellItems = new Int32Array(0);

function grid() {
  let minX = Infinity, minY = Infinity, minZ = Infinity, maxX = -Infinity, maxY = -Infinity, maxZ = -Infinity;
  for (let i = 0; i < count; i++) {
    const x = pos[i * 3], y = pos[i * 3 + 1], z = pos[i * 3 + 2];
    if (x < minX) minX = x; if (x > maxX) maxX = x;
    if (y < minY) minY = y; if (y > maxY) maxY = y;
    if (z < minZ) minZ = z; if (z > maxZ) maxZ = z;
  }
  let size = CUTOFF;
  let gx = Math.floor((maxX - minX) / size) + 1, gy = Math.floor((maxY - minY) / size) + 1, gz = Math.floor((maxZ - minZ) / size) + 1;
  // A layout thrown far out must not ask for a huge grid.
  while (gx * gy * gz > 32768) {
    size *= 2;
    gx = Math.floor((maxX - minX) / size) + 1; gy = Math.floor((maxY - minY) / size) + 1; gz = Math.floor((maxZ - minZ) / size) + 1;
  }
  const cells = gx * gy * gz;
  if (cellStart.length < cells + 1) cellStart = new Int32Array(cells + 1);
  cellStart.fill(0, 0, cells + 1);
  for (let i = 0; i < count; i++) {
    const cx = Math.floor((pos[i * 3] - minX) / size), cy = Math.floor((pos[i * 3 + 1] - minY) / size), cz = Math.floor((pos[i * 3 + 2] - minZ) / size);
    const c = (cz * gy + cy) * gx + cx;
    cellOf[i] = c;
    cellStart[c + 1]++;
  }
  for (let c = 0; c < cells; c++) cellStart[c + 1] += cellStart[c];
  // Fill each cell from its start; every start ends up at the next cell's.
  for (let i = 0; i < count; i++) {
    const c = cellOf[i];
    cellItems[cellStart[c]++] = i;
  }
  // Shift the starts back into place.
  for (let c = cells; c > 0; c--) cellStart[c] = cellStart[c - 1];
  cellStart[0] = 0;
  return { gx, gy, gz };
}

function repel(i, j) {
  const wi = kind[i] === NEURON ? 1 : 5, wj = kind[j] === NEURON ? 1 : 5;
  // Memories of different projects push harder: the clusters stay apart.
  const apart = group[i] !== group[j] ? 5 : 1;
  let dx = pos[j * 3] - pos[i * 3], dy = pos[j * 3 + 1] - pos[i * 3 + 1], dz = pos[j * 3 + 2] - pos[i * 3 + 2];
  let d2 = dx * dx + dy * dy + dz * dz;
  if (d2 > CUTOFF * CUTOFF) return;
  if (d2 < 0.01) { dx = Math.random() - 0.5; dy = Math.random() - 0.5; dz = Math.random() - 0.5; d2 = 0.25; }
  const force = (wi * wj * apart * 520) / (d2 + 40);
  const d = Math.sqrt(d2);
  const fx = (dx / d) * force, fy = (dy / d) * force, fz = (dz / d) * force;
  vel[i * 3] -= fx; vel[i * 3 + 1] -= fy; vel[i * 3 + 2] -= fz;
  vel[j * 3] += fx; vel[j * 3 + 1] += fy; vel[j * 3 + 2] += fz;
}

function tick() {
  const { gx, gy, gz } = grid();
  // Repulsion between nodes in the same or a neighbouring cell.
  for (let i = 0; i < count; i++) {
    const c = cellOf[i];
    const cx = c % gx, cy = Math.floor(c / gx) % gy, cz = Math.floor(c / (gx * gy));
    for (let z = Math.max(cz - 1, 0); z <= Math.min(cz + 1, gz - 1); z++) {
      for (let y = Math.max(cy - 1, 0); y <= Math.min(cy + 1, gy - 1); y++) {
        for (let x = Math.max(cx - 1, 0); x <= Math.min(cx + 1, gx - 1); x++) {
          const cell = (z * gy + y) * gx + x;
          for (let k = cellStart[cell], end = cellStart[cell + 1]; k < end; k++) {
            const j = cellItems[k];
            if (j > i) repel(i, j);
          }
        }
      }
    }
  }
  // Projects keep their distance at any range, so the clusters spread
  // over a ball instead of piling up.
  for (let a = 0; a < hubs.length; a++) {
    for (let b = a + 1; b < hubs.length; b++) {
      const i = hubs[a], j = hubs[b];
      const dx = pos[j * 3] - pos[i * 3], dy = pos[j * 3 + 1] - pos[i * 3 + 1], dz = pos[j * 3 + 2] - pos[i * 3 + 2];
      const d = Math.sqrt(dx * dx + dy * dy + dz * dz) || 0.01;
      const force = 2500 / (d + 60);
      const fx = (dx / d) * force, fy = (dy / d) * force, fz = (dz / d) * force;
      vel[i * 3] -= fx; vel[i * 3 + 1] -= fy; vel[i * 3 + 2] -= fz;
      vel[j * 3] += fx; vel[j * 3 + 1] += fy; vel[j * 3 + 2] += fz;
    }
  }
  // Agents spread over their shell the same way.
  for (let a = 0; a < agents.length; a++) {
    for (let b = a + 1; b < agents.length; b++) {
      const i = agents[a], j = agents[b];
      const dx = pos[j * 3] - pos[i * 3], dy = pos[j * 3 + 1] - pos[i * 3 + 1], dz = pos[j * 3 + 2] - pos[i * 3 + 2];
      const d = Math.sqrt(dx * dx + dy * dy + dz * dz) || 0.01;
      const force = 1500 / (d + 60);
      const fx = (dx / d) * force, fy = (dy / d) * force, fz = (dz / d) * force;
      vel[i * 3] -= fx; vel[i * 3 + 1] -= fy; vel[i * 3 + 2] -= fz;
      vel[j * 3] += fx; vel[j * 3 + 1] += fy; vel[j * 3 + 2] += fz;
    }
  }
  // Springs.
  for (let l = 0; l < linkA.length; l++) {
    const a = linkA[l], b = linkB[l];
    const dx = pos[b * 3] - pos[a * 3], dy = pos[b * 3 + 1] - pos[a * 3 + 1], dz = pos[b * 3 + 2] - pos[a * 3 + 2];
    const d = Math.sqrt(dx * dx + dy * dy + dz * dz) || 0.01;
    let rest = 58, stiffness = 0.02 + linkStrength[l] * 0.05;
    if (linkKind[l] === LINK_HUB) { rest = 46 + Math.sqrt(members[a] || members[b] || 1) * 11; stiffness = 0.05; }
    else if (linkKind[l] === LINK_AGENT) { rest = 230; stiffness = 0.008; }
    const pull = (d - rest) * stiffness;
    const fx = (dx / d) * pull, fy = (dy / d) * pull, fz = (dz / d) * pull;
    vel[a * 3] += fx; vel[a * 3 + 1] += fy; vel[a * 3 + 2] += fz;
    vel[b * 3] -= fx; vel[b * 3 + 1] -= fy; vel[b * 3 + 2] -= fz;
  }
  // Gravity, damping, a speed cap so a crowded start cannot explode.
  // Agents keep to a shell around the cloud instead of its middle.
  let spread = 0, memories = 0;
  for (let i = 0; i < count; i++) {
    if (kind[i] !== NEURON) continue;
    const o = i * 3;
    spread += pos[o] * pos[o] + pos[o + 1] * pos[o + 1] + pos[o + 2] * pos[o + 2];
    memories++;
  }
  const shell = Math.max(AGENT_SHELL, Math.sqrt(spread / Math.max(memories, 1)) * 1.15);
  for (let i = 0; i < count; i++) {
    const g = kind[i] === HUB ? 0.004 : kind[i] === AGENT ? 0 : 0.0025;
    const o = i * 3;
    if (kind[i] === AGENT) {
      const d = Math.sqrt(pos[o] * pos[o] + pos[o + 1] * pos[o + 1] + pos[o + 2] * pos[o + 2]) || 0.01;
      const pull = ((d - shell) * 0.2) / d;
      vel[o] -= pos[o] * pull; vel[o + 1] -= pos[o + 1] * pull; vel[o + 2] -= pos[o + 2] * pull;
    }
    if (fixed[i]) { vel[o] = 0; vel[o + 1] = 0; vel[o + 2] = 0; continue; }
    let vx = (vel[o] - pos[o] * g) * 0.82, vy = (vel[o + 1] - pos[o + 1] * g) * 0.82, vz = (vel[o + 2] - pos[o + 2] * g) * 0.82;
    const speed = Math.sqrt(vx * vx + vy * vy + vz * vz);
    if (speed > 60) { const s = 60 / speed; vx *= s; vy *= s; vz *= s; }
    vel[o] = vx; vel[o + 1] = vy; vel[o + 2] = vz;
    pos[o] += vx * alpha; pos[o + 1] += vy * alpha; pos[o + 2] += vz * alpha;
  }
  alpha *= DECAY;
}

function post() {
  if (!owed) return;
  const buffer = spare.find((b) => b.length === count * 3);
  if (!buffer) return; // the page still holds both; it gets the next ones
  spare.splice(spare.indexOf(buffer), 1);
  buffer.set(pos.subarray(0, count * 3));
  owed = false;
  self.postMessage({ type: "positions", positions: buffer, alpha, settled: alpha < SETTLED, generation }, [buffer.buffer]);
}

function loop() {
  timer = 0;
  if (paused || !count) return;
  if (alpha >= SETTLED) { tick(); owed = true; }
  post();
  // Keep going while moving, or while the last positions wait for a buffer.
  if (alpha >= SETTLED || owed) timer = setTimeout(loop, TICK_MS);
}

function wake() {
  if (!timer && !paused) timer = setTimeout(loop, 0);
}

self.onmessage = (event) => {
  const message = event.data;
  if (message.type === "data") {
    generation = message.generation;
    count = message.kind.length;
    pos = message.positions;
    vel = new Float32Array(count * 3);
    kind = message.kind; members = message.members; group = message.group;
    fixed = new Uint8Array(count);
    linkA = message.linkA; linkB = message.linkB; linkKind = message.linkKind; linkStrength = message.linkStrength;
    const hubList = [], agentList = [];
    for (let i = 0; i < count; i++) {
      if (kind[i] === HUB) hubList.push(i);
      else if (kind[i] === AGENT) agentList.push(i);
    }
    hubs = Int32Array.from(hubList);
    agents = Int32Array.from(agentList);
    cellOf = new Int32Array(count); cellItems = new Int32Array(count);
    spare.length = 0;
    for (let k = 0; k < 2; k++) spare.push(new Float32Array(count * 3));
    // An update carries on from where the layout was: it does not stop
    // one that is still settling.
    alpha = message.update ? Math.max(alpha, message.alpha) : message.alpha;
    // Settle out of sight first, so the first picture is already organised.
    for (let k = 0; k < (message.warmup || 0) && alpha >= SETTLED; k++) tick();
    owed = true;
    post();
    wake();
  } else if (message.type === "return") {
    if (message.positions.length === count * 3) spare.push(message.positions);
    wake();
  } else if (message.type === "drag") {
    const i = message.index;
    if (i < 0 || i >= count) return;
    fixed[i] = 1;
    pos[i * 3] = message.x; pos[i * 3 + 1] = message.y; pos[i * 3 + 2] = message.z;
    alpha = Math.max(alpha, 0.3);
    owed = true;
    wake();
  } else if (message.type === "release") {
    if (message.index >= 0 && message.index < count) fixed[message.index] = 0;
  } else if (message.type === "pause") {
    paused = true;
    clearTimeout(timer); timer = 0;
  } else if (message.type === "resume") {
    paused = false;
    wake();
  }
};
