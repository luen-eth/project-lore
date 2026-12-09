// These checks run the actual UI helpers and Claude status-line hook.
// No Rust build, account credential or provider call is needed.
const assert = require("node:assert/strict");
const test = require("node:test");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { execFileSync } = require("node:child_process");
const { freshness, windowValue } = require("../assets/bento.js");
const { quotaSample } = require("../assets/claude-usage.cjs");

test("missing, invalid and out-of-range usage never becomes zero usage", () => {
  for (const used_percent of [undefined, null, "0", NaN, Infinity, -1, 101]) {
    assert.equal(windowValue({ used_percent }, "available", 1000).state, "unavailable");
  }
  assert.deepEqual(windowValue({ used_percent: 0 }, "available", 1000), { state: "available", used: 0, remaining: 100 });
  assert.deepEqual(windowValue({ used_percent: 100 }, "available", 1000), { state: "available", used: 100, remaining: 0 });
});

test("expired and stale windows do not claim a current remaining allowance", () => {
  assert.deepEqual(windowValue({ used_percent: 30, resets_at: 999 }, "available", 1000), { state: "expired" });
  assert.deepEqual(windowValue({ used_percent: 30, resets_at: 2000 }, "stale", 1000), { state: "stale" });
  assert.equal(windowValue({ used_percent: 37.5, resets_at: 2000 }, "available", 1000).remaining, 62.5);
});

test("freshness uses observation time, not a UI refresh time", () => {
  const agent = { state: "ready", fetched_at: 900, limits: { fetched_at: 900 } };
  assert.equal(freshness(agent, 1000), "available");
  assert.equal(freshness(agent, 1800), "stale");
  assert.equal(freshness({ ...agent, error: "refresh failed" }, 1000), "stale");
  assert.equal(freshness({ ...agent, state: "offline" }, 1000), "stale");
  assert.equal(freshness({ state: "ready" }, 1000), "unavailable");
  assert.equal(freshness({ ...agent, fetched_at: 1200 }, 1000), "unavailable");
});

test("Claude windows are independently optional and retain exact numbers", () => {
  assert.equal(quotaSample({ model: {} }, 1000), null);
  assert.deepEqual(quotaSample({ rate_limits: {
    five_hour: { used_percentage: 12.5, resets_at: 1500 },
    seven_day: null,
    spend_limit: { used_percentage: 120, resets_at: 2500 },
  } }, 1000), { fetched_at: 1000, rate_limits: { five_hour: { used_percentage: 12.5, resets_at: 1500 } } });
});

test("Claude drops expired fields and empty telemetry invalidates old windows", () => {
  const sample = quotaSample({ rate_limits: {
    five_hour: { used_percentage: 90, resets_at: 1000 },
    seven_day: { used_percentage: "20", resets_at: 2000 },
  } }, 1000);
  assert.deepEqual(sample, { fetched_at: 1000, rate_limits: {} });
});

test("real status-line hook persists only quota fields with private permissions", () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "lore-usage-test-"));
  try {
    const now = Math.floor(Date.now() / 1000);
    const input = { cwd: "/private/example", transcript_path: "/private/transcript", account: "private-example",
      rate_limits: { five_hour: { used_percentage: 42, resets_at: now + 3600, ignored: "private-example" } } };
    const output = execFileSync(process.execPath, [path.resolve(__dirname, "../assets/claude-usage.cjs")], {
      env: { CLAUDE_CONFIG_DIR: directory }, input: JSON.stringify(input), encoding: "utf8",
    });
    assert.equal(output, "5h: 58% left");
    const file = path.join(directory, "lore-usage.json");
    const text = fs.readFileSync(file, "utf8");
    assert.equal(text.includes("private"), false);
    assert.deepEqual(Object.keys(JSON.parse(text)).sort(), ["fetched_at", "rate_limits"]);
    assert.equal(fs.statSync(file).mode & 0o777, 0o600);
  } finally { fs.rmSync(directory, { recursive: true, force: true }); }
});

test("oversized or malformed hook input neither writes nor emits its payload", () => {
  for (const input of ["not-json", JSON.stringify({ padding: "x".repeat(270000), rate_limits: {} })]) {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), "lore-usage-test-"));
    try {
      const output = execFileSync(process.execPath, [path.resolve(__dirname, "../assets/claude-usage.cjs")], {
        env: { CLAUDE_CONFIG_DIR: directory }, input, encoding: "utf8",
      });
      assert.equal(output, "");
      assert.deepEqual(fs.readdirSync(directory), []);
    } finally { fs.rmSync(directory, { recursive: true, force: true }); }
  }
});
