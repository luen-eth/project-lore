const test = require("node:test");
const assert = require("node:assert/strict");
const { choices, binding, createKeyCache } = require("../assets/modelkeys.js");

test("a provider menu never offers another provider's saved key", () => {
  const keys = [{ id: "a", provider: "anthropic", name: "Team" }, { id: "b", provider: "deepseek", name: "Team" }, null, { id: 3, provider: "anthropic", name: "bad" }];
  assert.deepEqual(choices(keys, "anthropic"), [keys[0]]);
  assert.deepEqual(choices(keys, "openai"), []);
});

test("saved selections are scoped to both consumer and provider", () => {
  const data = { bindings: [
    { consumer: "whatsapp", provider: "anthropic", key_id: "a" },
    { consumer: "builtin:claude-builtin", provider: "anthropic", key_id: "c" },
    { consumer: "whatsapp", provider: "deepseek", key_id: null },
  ] };
  assert.equal(binding(data, "whatsapp", "anthropic"), "a");
  assert.equal(binding(data, "builtin:claude-builtin", "anthropic"), "c");
  assert.equal(binding(data, "whatsapp", "deepseek"), "");
});

test("sign-out invalidates an in-flight key list before it can appear in another session", async () => {
  let resolve;
  const cache = createKeyCache(() => new Promise(done => { resolve = done; }));
  const request = cache.load(); await Promise.resolve();
  cache.clear(); resolve({ keys: [{ name: "Previous session" }] });
  await assert.rejects(request, /view changed/);
});

test("rotation invalidates an older response even when it finishes after the new one", async () => {
  const pending = [];
  const cache = createKeyCache(() => new Promise(done => pending.push(done)));
  const first = cache.load(); await Promise.resolve();
  const second = cache.load(true); await Promise.resolve();
  pending[1]({ keys: ["new"] }); assert.deepEqual(await second, { keys: ["new"] });
  pending[0]({ keys: ["old"] }); await assert.rejects(first, /view changed/);
  assert.deepEqual(await cache.load(), { keys: ["new"] });
});
