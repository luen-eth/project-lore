/* Claude Code statusLine hook. It keeps only the documented quota numbers
   in the disposable CLI home. Prompts, paths, account ids and credentials
   are never copied. The runner independently validates the saved sample. */
"use strict";

const fs = require("node:fs");
const path = require("node:path");
const MAX_INPUT = 256 * 1024;

function quotaSample(input, now = Math.floor(Date.now() / 1000)) {
  if (!input || typeof input !== "object" || !input.rate_limits || typeof input.rate_limits !== "object") return null;
  const rate_limits = {};
  for (const name of ["five_hour", "seven_day", "spend_limit"]) {
    const window = input.rate_limits[name];
    if (!window || typeof window.used_percentage !== "number" || !Number.isFinite(window.used_percentage)
      || window.used_percentage < 0 || window.used_percentage > 100) continue;
    if (!Number.isSafeInteger(window.resets_at) || window.resets_at <= now) continue;
    rate_limits[name] = { used_percentage: window.used_percentage, resets_at: window.resets_at };
  }
  // An empty sample invalidates earlier windows once the CLI drops them.
  return { fetched_at: now, rate_limits };
}

function saveSample(sample, directory) {
  if (!sample || !directory) return;
  const temporary = path.join(directory, `.lore-usage-${process.pid}.tmp`);
  let fd;
  try {
    fd = fs.openSync(temporary, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, 0o600);
    fs.writeFileSync(fd, JSON.stringify(sample));
    fs.closeSync(fd); fd = undefined;
    fs.renameSync(temporary, path.join(directory, "lore-usage.json"));
  } finally {
    if (fd !== undefined) fs.closeSync(fd);
    try { fs.unlinkSync(temporary); } catch { /* renamed or not created */ }
  }
}

if (require.main === module) {
  let bytes = 0, chunks = [];
  process.stdin.on("data", (chunk) => {
    bytes += chunk.length;
    if (bytes <= MAX_INPUT) chunks.push(chunk);
    else chunks = [];
  });
  process.stdin.on("end", () => {
    if (bytes > MAX_INPUT) return;
    try {
      const sample = quotaSample(JSON.parse(Buffer.concat(chunks).toString("utf8")));
      saveSample(sample, process.env.CLAUDE_CONFIG_DIR);
      if (sample) {
        const labels = { five_hour: "5h", seven_day: "7d", spend_limit: "spend" };
        process.stdout.write(Object.entries(sample.rate_limits)
          .map(([key, value]) => `${labels[key]}: ${Math.round(100 - value.used_percentage)}% left`).join(" · "));
      }
    } catch { /* A missing/old CLI payload must not break its status line. */ }
  });
}

module.exports = { quotaSample, saveSample };
