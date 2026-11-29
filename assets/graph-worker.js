"use strict";

/* project-lore admin view: the memory graph's force layout, off the page's
   main thread, in 3D (the WebGL view) or 2D (the flat view: z stays 0).
   The page sends the nodes and links once per data change; this worker
   moves them until the layout settles and sends the positions back in
   transferable Float32Arrays (two of them circulate, so nothing is
   allocated per tick). No dependencies.

   The shape: every project hub has a home ("anchor"). The biggest project
   sits in the middle and the others are packed outwards by size, each
   given room for its own cluster, along a low-discrepancy spiral, so the
   cloud grows with the number and size of projects instead of piling up
   in the centre. Memories ring their hub; links between memories of
   different projects barely pull, so they cannot drag the clusters
   together. Agents sit on a shell around the cloud, on the side of the
   projects they wrote in; their links pull nothing. */

const NEURON = 0, HUB = 1, AGENT = 2;
const LINK_HUB = 0, LINK_SYNAPSE = 1, LINK_AGENT = 2;
const CUTOFF = 150; // repulsion reach; a grid of this cell size finds the pairs
const SETTLED = 0.02; // below this alpha the layout stops
const DECAY = 0.986;
const TICK_MS = 16;
const GAP3 = 40, GAP2 = 34; // between neighbouring clusters
// How much of the ball (disc) the clusters fill. The flat view keeps the
// loose, scattered look of the 11/25 page (the owner's choice): the
// clusters fill under a third of the disc, with open sky between them.
const PACK3 = 0.16, PACK2 = 0.3;
// Plastic-number steps: any run of consecutive hubs spreads over the sphere.
const STEP1 = 0.7548776662466927, STEP2 = 0.5698402909980532;
const GOLDEN_ANGLE = Math.PI * (3 - Math.sqrt(5));

let count = 0, dims = 3;
let pos = new Float32Array(0), vel = new Float32Array(0);
let group = new Int32Array(0);
let kind = new Uint8Array(0), fixed = new Uint8Array(0), members = new Float32Array(0);
let linkA = new Int32Array(0), linkB = new Int32Array(0), linkKind = new Uint8Array(0), linkStrength = new Float32Array(0);
let hubs = new Int32Array(0), agents = new Int32Array(0);
let anchor = new Float32Array(0); // hubs' homes, agents' places on the shell
let reach = new Float32Array(0); // per hub: the radius its cluster needs
let cloud = 200; // radius of the packed clusters
// The classic layout (the 11/25 page's force simulation, in 3D): the
// page's 2D view runs it on the main thread; the 3D view asks for it here.
let classic = false;
let alpha = 0;
let paused = false, timer = 0, generation = 0;
// Buffers the page has handed back, ready to carry positions again.
const spare = [];
let owed = false; // the latest positions still have to reach the page

// The spatial grid, reused between ticks.
let cellOf = new Int32Array(0), cellStart = new Int32Array(0), cellItems = new Int32Array(0);

function frac(x) { return x - Math.floor(x); }

/* How far a hub's memories sit from it, for a project of m memories. */
function ringRadius(m) {
  m = Math.max(m, 1);
  return dims === 3 ? 14 + 12 * Math.cbrt(m) : 8 + 6 * Math.sqrt(m);
}

/* Homes for the hubs (largest first, from the middle outwards), the
   cloud's radius, and the agents' places on the shell around it. */
function placeAnchors() {
  anchor = new Float32Array(count * 3);
  reach = new Float32Array(count);
  // 3D packs the largest in the middle; the flat view scatters them
  // through the field (a fixed shuffle of the large ones among the rest),
  // so no single bright core forms.
  const order = Array.from(hubs).sort((a, b) => members[b] - members[a] || a - b);
  if (dims === 2 && order.length > 3) {
    const big = order.slice(0, Math.min(16, order.length));
    const rest = order.slice(big.length);
    order.length = 0;
    const stride = Math.max(Math.floor((rest.length + big.length) / big.length), 1);
    let b = 0;
    for (let k = 0, r = 0; b < big.length || r < rest.length; k++) {
      if (b < big.length && (k % stride === Math.floor(stride / 2) || r >= rest.length)) order.push(big[b++]);
      else order.push(rest[r++]);
    }
  }
  let filled = 0;
  cloud = 0;
  order.forEach((h, k) => {
    const f = ringRadius(members[h]) * 1.3 + (dims === 3 ? GAP3 : GAP2);
    reach[h] = f;
    const o = h * 3;
    if (dims === 3) {
      const r = k === 0 ? 0 : Math.cbrt((filled + (f * f * f) / 2) / PACK3);
      filled += f * f * f;
      const u = (0.5 + k * STEP1) % 1, v = (0.5 + k * STEP2) % 1;
      const z = 1 - 2 * u, s = Math.sqrt(Math.max(1 - z * z, 0)), t = 2 * Math.PI * v;
      anchor[o] = r * s * Math.cos(t); anchor[o + 1] = r * z; anchor[o + 2] = r * s * Math.sin(t);
      cloud = Math.max(cloud, r + f);
    } else {
      // A fixed jitter per place (no randomness: the same projects give the
      // same picture) breaks the spiral up into a scattered field.
      const jr = frac(Math.sin(k * 12.9898 + 4.1) * 43758.5453), jt = frac(Math.sin(k * 78.233 + 1.7) * 24634.6345);
      const r = k === 0 ? 0 : Math.sqrt((filled + (f * f) / 2) / PACK2) * (0.78 + 0.44 * jr);
      filled += f * f;
      const t = k * GOLDEN_ANGLE + (jt - 0.5) * 1.1;
      anchor[o] = r * Math.cos(t); anchor[o + 1] = r * Math.sin(t);
      cloud = Math.max(cloud, r + f);
    }
  });
  if (!order.length) cloud = 200;
  // Agents: towards the projects they wrote in, on a shell outside.
  const sum = new Float32Array(count * 3), seen = new Float32Array(count);
  for (let l = 0; l < linkA.length; l++) {
    if (linkKind[l] !== LINK_AGENT) continue;
    let a = linkA[l], h = linkB[l];
    if (kind[a] !== AGENT) { const t = a; a = h; h = t; }
    if (kind[a] !== AGENT || kind[h] !== HUB) continue;
    const ho = h * 3, d = Math.hypot(anchor[ho], anchor[ho + 1], anchor[ho + 2]);
    if (d < 1) continue;
    // Big projects count more.
    const w = Math.sqrt(members[h] || 1);
    for (let k = 0; k < 3; k++) sum[a * 3 + k] += (anchor[ho + k] / d) * w;
    seen[a] += w;
  }
  const shell = cloud * 1.03 + 40;
  agents.forEach((a, k) => {
    const o = a * 3;
    let x = seen[a] ? sum[o] / seen[a] : 0, y = seen[a] ? sum[o + 1] / seen[a] : 0, z = seen[a] ? sum[o + 2] / seen[a] : 0;
    // A spread of their own keeps agents who wrote everywhere apart.
    if (dims === 3) {
      const u = (0.5 + k * STEP1 + 0.25) % 1, v = (0.5 + k * STEP2) % 1;
      const zz = 1 - 2 * u, s = Math.sqrt(Math.max(1 - zz * zz, 0)), t = 2 * Math.PI * v;
      x += 0.45 * s * Math.cos(t); y += 0.45 * zz; z += 0.45 * s * Math.sin(t);
    } else {
      const t = (k / Math.max(agents.length, 1)) * Math.PI * 2 + 0.4;
      x += 0.45 * Math.cos(t); y += 0.45 * Math.sin(t); z = 0;
    }
    const d = Math.hypot(x, y, z) || 1;
    anchor[o] = (x / d) * shell; anchor[o + 1] = (y / d) * shell; anchor[o + 2] = (z / d) * shell;
  });
}

/* Positions for nodes the page had no place for: hubs at home, memories
   around their hub, agents on the shell. */
function seed(known) {
  const random = Math.random;
  for (let i = 0; i < count; i++) {
    if (known && known[i]) continue;
    const o = i * 3;
    if (kind[i] === HUB || kind[i] === AGENT) {
      pos[o] = anchor[o] + (random() - 0.5) * 4; pos[o + 1] = anchor[o + 1] + (random() - 0.5) * 4; pos[o + 2] = dims === 3 ? anchor[o + 2] + (random() - 0.5) * 4 : 0;
    }
  }
  for (let i = 0; i < count; i++) {
    if ((known && known[i]) || kind[i] !== NEURON) continue;
    const o = i * 3, h = group[i];
    let x = random() * 2 - 1, y = random() * 2 - 1, z = dims === 3 ? random() * 2 - 1 : 0;
    const d = Math.hypot(x, y, z) || 1;
    const r = h >= 0 ? ringRadius(members[h]) * (0.7 + random() * 0.4) : 40;
    const cx = h >= 0 ? pos[h * 3] : 0, cy = h >= 0 ? pos[h * 3 + 1] : 0, cz = h >= 0 ? pos[h * 3 + 2] : 0;
    pos[o] = cx + (x / d) * r; pos[o + 1] = cy + (y / d) * r; pos[o + 2] = dims === 3 ? cz + (z / d) * r : 0;
  }
}

function grid(cell) {
  let minX = Infinity, minY = Infinity, minZ = Infinity, maxX = -Infinity, maxY = -Infinity, maxZ = -Infinity;
  for (let i = 0; i < count; i++) {
    const x = pos[i * 3], y = pos[i * 3 + 1], z = pos[i * 3 + 2];
    if (x < minX) minX = x; if (x > maxX) maxX = x;
    if (y < minY) minY = y; if (y > maxY) maxY = y;
    if (z < minZ) minZ = z; if (z > maxZ) maxZ = z;
  }
  let size = cell || CUTOFF;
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
  return { gx, gy, gz, size };
}

function repel(i, j) {
  // Agents keep to their shell; the memories and hubs push each other.
  if (kind[i] === AGENT || kind[j] === AGENT) return;
  const wi = kind[i] === NEURON ? 1 : 3, wj = kind[j] === NEURON ? 1 : 3;
  // Memories of different projects push harder: the clusters stay apart.
  const apart = group[i] !== group[j] ? 3 : 1;
  let dx = pos[j * 3] - pos[i * 3], dy = pos[j * 3 + 1] - pos[i * 3 + 1], dz = pos[j * 3 + 2] - pos[i * 3 + 2];
  let d2 = dx * dx + dy * dy + dz * dz;
  if (d2 > CUTOFF * CUTOFF) return;
  if (d2 < 0.01) { dx = Math.random() - 0.5; dy = Math.random() - 0.5; dz = dims === 3 ? Math.random() - 0.5 : 0; d2 = dx * dx + dy * dy + dz * dz || 0.25; }
  const force = (wi * wj * apart * 420) / (d2 + 40);
  const d = Math.sqrt(d2);
  const fx = (dx / d) * force, fy = (dy / d) * force, fz = (dz / d) * force;
  vel[i * 3] -= fx; vel[i * 3 + 1] -= fy; vel[i * 3 + 2] -= fz;
  vel[j * 3] += fx; vel[j * 3 + 1] += fy; vel[j * 3 + 2] += fz;
}

/* The 11/25 page's forces, with a third axis: every node pushes every
   other within 300 (hubs and agents five times as hard), links pull to a
   rest length (58 between memories, 46 + 11√m from a project, 230 from an
   agent), a light pull to the middle, damping 0.82, alpha × 0.992. */
function classicSeed(known) {
  const random = Math.random;
  const sphere = (r) => {
    let x, y, z, d;
    do { x = random() * 2 - 1; y = random() * 2 - 1; z = random() * 2 - 1; d = x * x + y * y + z * z; } while (d > 1 || d < 0.01);
    return [x * r, y * r, z * r];
  };
  for (let i = 0; i < count; i++) {
    if ((known && known[i]) || kind[i] === NEURON) continue;
    const [x, y, z] = sphere(kind[i] === AGENT ? 420 : 260);
    pos[i * 3] = x; pos[i * 3 + 1] = y; pos[i * 3 + 2] = z;
  }
  for (let i = 0; i < count; i++) {
    if ((known && known[i]) || kind[i] !== NEURON) continue;
    const h = group[i];
    const [x, y, z] = sphere(60);
    pos[i * 3] = (h >= 0 ? pos[h * 3] : 0) + x; pos[i * 3 + 1] = (h >= 0 ? pos[h * 3 + 1] : 0) + y; pos[i * 3 + 2] = (h >= 0 ? pos[h * 3 + 2] : 0) + z;
  }
}

function classicTick() {
  const { gx, gy, gz } = grid(300);
  const weight = (i) => (kind[i] === NEURON ? 1 : 5);
  for (let i = 0; i < count; i++) {
    const c = cellOf[i];
    const cx = c % gx, cy = Math.floor(c / gx) % gy, cz = Math.floor(c / (gx * gy));
    for (let z = Math.max(cz - 1, 0); z <= Math.min(cz + 1, gz - 1); z++) {
      for (let y = Math.max(cy - 1, 0); y <= Math.min(cy + 1, gy - 1); y++) {
        for (let x = Math.max(cx - 1, 0); x <= Math.min(cx + 1, gx - 1); x++) {
          const cell = (z * gy + y) * gx + x;
          for (let k = cellStart[cell], end = cellStart[cell + 1]; k < end; k++) {
            const j = cellItems[k];
            if (j <= i) continue;
            let dx = pos[j * 3] - pos[i * 3], dy = pos[j * 3 + 1] - pos[i * 3 + 1], dz = pos[j * 3 + 2] - pos[i * 3 + 2];
            let d2 = dx * dx + dy * dy + dz * dz;
            if (d2 > 90000) continue;
            if (d2 < 0.01) { dx = Math.random() - 0.5; dy = Math.random() - 0.5; dz = Math.random() - 0.5; d2 = 0.25; }
            const force = (weight(i) * weight(j) * 520) / (d2 + 40);
            const d = Math.sqrt(d2);
            const fx = (dx / d) * force, fy = (dy / d) * force, fz = (dz / d) * force;
            vel[i * 3] -= fx; vel[i * 3 + 1] -= fy; vel[i * 3 + 2] -= fz;
            vel[j * 3] += fx; vel[j * 3 + 1] += fy; vel[j * 3 + 2] += fz;
          }
        }
      }
    }
  }
  for (let l = 0; l < linkA.length; l++) {
    const a = linkA[l], b = linkB[l];
    const dx = pos[b * 3] - pos[a * 3], dy = pos[b * 3 + 1] - pos[a * 3 + 1], dz = pos[b * 3 + 2] - pos[a * 3 + 2];
    const d = Math.sqrt(dx * dx + dy * dy + dz * dz) || 0.01;
    let rest = 58, stiffness = 0.02 + linkStrength[l] * 0.05;
    if (linkKind[l] === LINK_HUB) { rest = 46 + Math.sqrt(members[a] || members[b] || 1) * 11; stiffness = 0.05; }
    if (linkKind[l] === LINK_AGENT) { rest = 230; stiffness = 0.008; }
    const pull = (d - rest) * stiffness;
    const fx = (dx / d) * pull, fy = (dy / d) * pull, fz = (dz / d) * pull;
    vel[a * 3] += fx; vel[a * 3 + 1] += fy; vel[a * 3 + 2] += fz;
    vel[b * 3] -= fx; vel[b * 3 + 1] -= fy; vel[b * 3 + 2] -= fz;
  }
  for (let i = 0; i < count; i++) {
    const o = i * 3;
    const gravity = kind[i] === HUB ? 0.012 : kind[i] === AGENT ? 0.0025 : 0.004;
    vel[o] -= pos[o] * gravity; vel[o + 1] -= pos[o + 1] * gravity; vel[o + 2] -= pos[o + 2] * gravity;
    if (fixed[i]) { vel[o] = 0; vel[o + 1] = 0; vel[o + 2] = 0; continue; }
    let vx = vel[o] * 0.82, vy = vel[o + 1] * 0.82, vz = vel[o + 2] * 0.82;
    const speed = Math.sqrt(vx * vx + vy * vy + vz * vz);
    if (speed > 60) { const s = 60 / speed; vx *= s; vy *= s; vz *= s; }
    vel[o] = vx; vel[o + 1] = vy; vel[o + 2] = vz;
    pos[o] += vx * alpha; pos[o + 1] += vy * alpha; pos[o + 2] += vz * alpha;
  }
  alpha *= 0.992;
  let far = 0;
  for (let i = 0; i < count; i++) far = Math.max(far, Math.hypot(pos[i * 3], pos[i * 3 + 1], pos[i * 3 + 2]));
  cloud = far || 200;
}

function tick() {
  if (classic) { classicTick(); return; }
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
  // Hubs: drawn home, and two clusters never overlap.
  for (let a = 0; a < hubs.length; a++) {
    const i = hubs[a], o = i * 3;
    vel[o] += (anchor[o] - pos[o]) * 0.05; vel[o + 1] += (anchor[o + 1] - pos[o + 1]) * 0.05; vel[o + 2] += (anchor[o + 2] - pos[o + 2]) * 0.05;
    for (let b = a + 1; b < hubs.length; b++) {
      const j = hubs[b];
      const dx = pos[j * 3] - pos[o], dy = pos[j * 3 + 1] - pos[o + 1], dz = pos[j * 3 + 2] - pos[o + 2];
      const need = (reach[i] + reach[j]) * 0.92;
      const d2 = dx * dx + dy * dy + dz * dz;
      if (d2 >= need * need) continue;
      const d = Math.sqrt(d2) || 0.01;
      const push = (need - d) * 0.06;
      const fx = (dx / d) * push, fy = (dy / d) * push, fz = (dz / d) * push;
      vel[o] -= fx; vel[o + 1] -= fy; vel[o + 2] -= fz;
      vel[j * 3] += fx; vel[j * 3 + 1] += fy; vel[j * 3 + 2] += fz;
    }
  }
  // Agents: to their place on the shell, and apart from each other.
  for (let a = 0; a < agents.length; a++) {
    const i = agents[a], o = i * 3;
    vel[o] += (anchor[o] - pos[o]) * 0.06; vel[o + 1] += (anchor[o + 1] - pos[o + 1]) * 0.06; vel[o + 2] += (anchor[o + 2] - pos[o + 2]) * 0.06;
    for (let b = a + 1; b < agents.length; b++) {
      const j = agents[b];
      const dx = pos[j * 3] - pos[o], dy = pos[j * 3 + 1] - pos[o + 1], dz = pos[j * 3 + 2] - pos[o + 2];
      const d = Math.sqrt(dx * dx + dy * dy + dz * dz) || 0.01;
      const force = 900 / (d + 40);
      const fx = (dx / d) * force, fy = (dy / d) * force, fz = (dz / d) * force;
      vel[o] -= fx; vel[o + 1] -= fy; vel[o + 2] -= fz;
      vel[j * 3] += fx; vel[j * 3 + 1] += fy; vel[j * 3 + 2] += fz;
    }
  }
  // Springs. Agent links pull nothing (the agents have their places);
  // links across projects pull only a little.
  for (let l = 0; l < linkA.length; l++) {
    const kindOf = linkKind[l];
    if (kindOf === LINK_AGENT) continue;
    const a = linkA[l], b = linkB[l];
    const dx = pos[b * 3] - pos[a * 3], dy = pos[b * 3 + 1] - pos[a * 3 + 1], dz = pos[b * 3 + 2] - pos[a * 3 + 2];
    const d = Math.sqrt(dx * dx + dy * dy + dz * dz) || 0.01;
    let rest, stiffness;
    if (kindOf === LINK_HUB) {
      rest = ringRadius(members[a] || members[b] || 1);
      stiffness = 0.06;
    } else if (group[a] === group[b]) {
      rest = 22; stiffness = 0.012 + linkStrength[l] * 0.03;
    } else {
      rest = 0; stiffness = 0.0006;
    }
    const pull = (d - rest) * stiffness;
    const fx = (dx / d) * pull, fy = (dy / d) * pull, fz = (dz / d) * pull;
    vel[a * 3] += fx; vel[a * 3 + 1] += fy; vel[a * 3 + 2] += fz;
    vel[b * 3] -= fx; vel[b * 3 + 1] -= fy; vel[b * 3 + 2] -= fz;
  }
  // Damping and a speed cap so a crowded start cannot explode. Memories
  // without a project drift to the middle.
  for (let i = 0; i < count; i++) {
    const o = i * 3;
    if (fixed[i]) { vel[o] = 0; vel[o + 1] = 0; vel[o + 2] = 0; continue; }
    const g = kind[i] === NEURON && group[i] < 0 ? 0.003 : 0;
    let vx = (vel[o] - pos[o] * g) * 0.8, vy = (vel[o + 1] - pos[o + 1] * g) * 0.8, vz = dims === 3 ? (vel[o + 2] - pos[o + 2] * g) * 0.8 : 0;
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
  self.postMessage({ type: "positions", positions: buffer, alpha, settled: alpha < SETTLED, generation, cloud }, [buffer.buffer]);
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
    dims = message.dims === 2 ? 2 : 3;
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
    classic = !!message.classic && dims === 3;
    placeAnchors();
    // A first layout starts from scratch; an update keeps what the page
    // already placed and only seeds the newcomers.
    if (classic) classicSeed(message.update ? message.known : null);
    else seed(message.update ? message.known : null);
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
    pos[i * 3] = message.x; pos[i * 3 + 1] = message.y; pos[i * 3 + 2] = dims === 3 ? message.z : 0;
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
