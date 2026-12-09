const test = require("node:test");
const assert = require("node:assert/strict");
const { comparison, label } = require("../assets/security-candidates.js");

test("candidate comparison reports introduced and removed advisories separately", () => {
  assert.deepEqual(comparison({ current: { advisory_ids: ["OLD", "BOTH", "BOTH"] }, candidate: { advisory_ids: ["BOTH", "NEW"] } }),
    { current: 2, candidate: 2, removed: ["OLD"], introduced: ["NEW"] });
});
test("manual evidence and incomplete coverage never claim deployment verification", () => {
  assert.match(label("manual_rollout_recorded"), /Manual/);
  assert.match(label("manual_rollout_attention"), /failed/);
  assert.match(label("review_required"), /incomplete/);
  assert.equal(label("unrecognized"), "Unknown");
});
