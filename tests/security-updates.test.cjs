const assert = require("node:assert/strict");
const test = require("node:test");
const { list, statusLabel, policyPayload } = require("../assets/security-updates.js");

test("maintenance policy remains report-only until a complete pilot is reviewed", () => {
  const fields = { mode: "automatic", enabled: true, reviewed: false };
  assert.throws(() => policyPayload({}, fields, 12), /pilot/);
  assert.throws(() => policyPayload({}, { ...fields, reviewed: true }, null), /pilot/);
  const payload = policyPayload({ generation: 3 }, { ...fields, reviewed: true, threshold: "8", interval: "24", start: "2", hours: "2", packages: "openssl, openssl", services: "ssh.service", agent: "", whatsapp: false }, 12);
  assert.equal(payload.generation, 3);
  assert.equal(payload.pilot_run_id, 12);
  assert.equal(payload.agent, null);
  assert.deepEqual(payload.packages, ["openssl"]);
});

test("report mode does not carry an automatic-update pilot approval", () => {
  const payload = policyPayload({ pilot_run_id: 12 }, { mode: "report", threshold: 8, interval: 24, start: 2, hours: 2 }, 12);
  assert.equal(payload.enabled, false);
  assert.equal(payload.pilot_run_id, null);
  assert.equal(payload.whatsapp, false);
});

test("unknown outcomes cannot appear as successfully updated", () => {
  assert.equal(statusLabel("vendor-unknown"), "Unknown");
  assert.match(statusLabel("interrupted"), /inspect/);
  assert.match(statusLabel("reboot_required"), /Restart/);
  assert.deepEqual(list("pkg-a, pkg-b\npkg-a"), ["pkg-a", "pkg-b"]);
});
