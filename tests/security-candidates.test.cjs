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

test("only recent reviewed signed pairs can offer an automated rollout", () => {
  const { mayRollOut } = require("../assets/security-candidates.js");
  const item = { kind: "docker_image", status: "reviewed_manual_rollout",
    analysis: { complete: true, fetched_at: 10 },
    rollout_evidence: { source: "signed_images", server_id: 2 } };
  assert.equal(mayRollOut(item, 11), true);
  assert.equal(mayRollOut(item, 10 + 86400), false);
  assert.equal(mayRollOut(item, 9), false);
  for (const changes of [{ kind: "dependencies" }, { rollout_evidence: null },
    { status: "analysis_ready" }, { analysis: { complete: false, fetched_at: 10 } }]) {
    assert.equal(mayRollOut({ ...item, ...changes }, 20), false);
  }
  for (const state of ["deploying", "deployed", "rolled_back", "rollout_refused", "rollback_failed", "rollout_unknown"]) {
    assert.notEqual(label(state), "Unknown");
  }
});
