// Provider discovery checks without compilation, credentials or API calls.
const assert = require("node:assert/strict");
const test = require("node:test");
const { modelChoices, createModelDiscovery } = require("../assets/whatsapp.js");

function deferred() {
  let resolve, reject;
  const promise = new Promise((yes, no) => { resolve = yes; reject = no; });
  return { promise, resolve, reject };
}
function reply(provider, id) { return { provider, models: [{ id, name: id }] }; }
function fixture(request) {
  const applied = [], failures = [], activity = [];
  const controller = createModelDiscovery({ request,
    apply: (models) => applied.push(models),
    fail: (message) => failures.push(message),
    pending: (value) => activity.push(value),
  });
  return { controller, applied, failures, activity };
}

test("model choices use provider results, including future IDs, and preserve display names", () => {
  assert.deepEqual(modelChoices({ provider: "anthropic", models: [
    { id: "claude-future-model", name: "Future model" },
    { id: "claude-second-model", name: "" },
    { id: "claude-future-model", name: "Duplicate" },
    { id: "claude-old-model", lifecycle: "retired" },
  ] }, "anthropic"), [
    { id: "claude-future-model", name: "Future model", lifecycle: "" },
    { id: "claude-second-model", name: "claude-second-model", lifecycle: "" },
  ]);
});

test("a wrong provider or malformed catalog is an error, not an empty model list", () => {
  for (const body of [null, { provider: "deepseek", models: [] },
    { provider: "anthropic", models: null }, { provider: "anthropic", models: [{}] },
    { provider: "anthropic", models: [{ id: "bad\nmodel" }] }]) {
    assert.throws(() => modelChoices(body, "anthropic"), /model list/);
  }
  assert.deepEqual(modelChoices({ provider: "anthropic", models: [] }, "anthropic"), []);
});

test("discovery sends a trimmed replacement key only when supplied", async () => {
  const payloads = [];
  const f = fixture(async (payload) => { payloads.push(payload); return reply(payload.provider, "model"); });
  await f.controller.load("anthropic", "  example-test-value  ");
  await f.controller.load("deepseek", "  ");
  assert.deepEqual(payloads, [
    { provider: "anthropic", api_key: "example-test-value" }, { provider: "deepseek" },
  ]);
  assert.equal(f.applied.length, 2);
});

test("saved-key discovery sends only its reference, never a copied credential", async () => {
  const payloads = [];
  const f = fixture(async payload => { payloads.push(payload); return reply(payload.provider, "model"); });
  await f.controller.load("anthropic", "", "saved-key-a");
  await f.controller.load("anthropic", "replacement-test-value", "saved-key-a");
  assert.deepEqual(payloads, [
    { provider: "anthropic", key_id: "saved-key-a" },
    { provider: "anthropic", api_key: "replacement-test-value" },
  ]);
});

test("changing providers ignores an older list even when its request completes last", async () => {
  const first = deferred(), next = deferred();
  const f = fixture(({ provider }) => provider === "deepseek" ? first.promise : next.promise);
  const old = f.controller.load("deepseek", "");
  const current = f.controller.load("anthropic", "");
  next.resolve(reply("anthropic", "claude-selected"));
  await current;
  first.resolve(reply("deepseek", "deepseek-old"));
  await old;
  assert.deepEqual(f.applied.map((models) => models[0].id), ["claude-selected"]);
  assert.deepEqual(f.failures, []);
  assert.equal(f.activity.at(-1), false);
});

test("editing a key or closing a form invalidates its pending discovery", async () => {
  const response = deferred();
  const f = fixture(() => response.promise);
  const pending = f.controller.load("anthropic", "example-old-value");
  f.controller.cancel();
  response.resolve(reply("anthropic", "old-key-model"));
  await pending;
  assert.deepEqual(f.applied, []);
  assert.deepEqual(f.failures, []);
  assert.equal(f.activity.at(-1), false);
});

test("a stale failure cannot overwrite the new model list or busy state", async () => {
  const first = deferred(), next = deferred();
  let call = 0;
  const f = fixture(() => ++call === 1 ? first.promise : next.promise);
  const old = f.controller.load("anthropic", "example-old-value");
  const current = f.controller.load("anthropic", "example-new-value");
  first.reject(new Error("Old request failed"));
  await old;
  assert.equal(f.activity.at(-1), true);
  next.resolve(reply("anthropic", "new-key-model"));
  await current;
  assert.deepEqual(f.failures, []);
  assert.equal(f.applied[0][0].id, "new-key-model");
});

test("failed refresh preserves existing choices and reports the real failure", async () => {
  let count = 0;
  const f = fixture(async () => {
    if (++count === 1) return reply("anthropic", "saved-model");
    throw new Error("Provider is temporarily unavailable");
  });
  await f.controller.load("anthropic", "");
  await f.controller.load("anthropic", "");
  assert.equal(f.applied.length, 1);
  assert.equal(f.applied[0][0].id, "saved-model");
  assert.deepEqual(f.failures, ["Provider is temporarily unavailable"]);
  assert.equal(f.activity.at(-1), false);
});
