// Small controller checks; no Rust compilation, browser, or live Gateway calls.
// Run: node --test tests/gateway-panel.test.cjs
const assert = require("node:assert/strict");
const test = require("node:test");
const { gatewayTarget, formBody, createRequests } = require("../assets/gateway.js");

const origin = "https://lore.example";
function deferred() {
  let resolve;
  const promise = new Promise((done) => { resolve = done; });
  return { promise, resolve };
}
function response(html, url = origin + "/admin/gateway") {
  return { ok: true, status: 200, url, text: async () => html };
}
function fixture(request) {
  const rendered = [], failures = [], activity = [];
  const controller = createRequests({ request,
    render: (...args) => rendered.push(args),
    pending: (...args) => activity.push(args),
    fail: (message) => failures.push(message),
  });
  return { controller, rendered, failures, activity };
}

test("in-panel navigation preserves peer selection and section deep links", () => {
  const url = gatewayTarget("/admin/gateway?peer=peer-one#request", origin);
  assert.equal(url.searchParams.get("peer"), "peer-one");
  assert.equal(url.hash, "#request");
  assert.equal(gatewayTarget("/admin/gateway#notifications", origin).hash, "#notifications");
  assert.equal(gatewayTarget("/admin/gateway/map", origin).pathname, "/admin/gateway/map");
});

test("other sites, actions and unrelated Lore pages are not intercepted", () => {
  for (const value of ["https://other.example/admin/gateway", "/admin/gateway/action",
    "/admin/gateway/map/extra", "/admin", "/admin/api/session", "javascript:void(0)"]) {
    assert.equal(gatewayTarget(value, origin), null);
  }
});

test("form encoding retains every selected scope and record", () => {
  const body = formBody([["kind", "approve"], ["record", "one"], ["record", "two"],
    ["scope", "titles"], ["scope", "text"], ["text", "Spaces & Türkçe + text"]]);
  const decoded = new URLSearchParams(body.toString());
  assert.deepEqual(decoded.getAll("record"), ["one", "two"]);
  assert.deepEqual(decoded.getAll("scope"), ["titles", "text"]);
  assert.equal(decoded.get("text"), "Spaces & Türkçe + text");
  assert.throws(() => formBody([["record", { file: true }]]), /text fields only/);
});

test("a newer navigation wins even when the old request ignores abort", async () => {
  const first = deferred(), second = deferred();
  const calls = [];
  const f = fixture((url, options) => {
    calls.push(options);
    return calls.length === 1 ? first.promise : second.promise;
  });
  const old = f.controller.load("/admin/gateway");
  const latest = f.controller.load("/admin/gateway/map");
  assert.equal(calls[0].signal.aborted, true);
  second.resolve(response("new map"));
  await latest;
  first.resolve(response("old settings"));
  await old;
  assert.deepEqual(f.rendered.map(([html]) => html), ["new map"]);
  assert.deepEqual(f.failures, []);
});

test("closing or signing out prevents an in-flight body from restoring records", async () => {
  const body = deferred();
  const f = fixture(async () => ({ ...response(""), text: () => body.promise }));
  const load = f.controller.load("/admin/gateway");
  await Promise.resolve();
  f.controller.cancel();
  body.resolve("private panel contents");
  await load;
  assert.deepEqual(f.rendered, []);
  assert.deepEqual(f.failures, []);
  assert.deepEqual(f.activity.at(-1), [false]);
});

test("form posts retain their encoded body and the same-origin referrer policy", async () => {
  let sent;
  const body = formBody([["kind", "approve"], ["record", "one"], ["record", "two"]]);
  const f = fixture(async (url, options) => { sent = { url, options }; return response("updated"); });
  await f.controller.load("/admin/gateway/action", { method: "POST", body });
  assert.equal(sent.options.method, "POST");
  assert.equal(sent.options.referrerPolicy, "same-origin");
  assert.deepEqual(sent.options.body.getAll("record"), ["one", "two"]);
  assert.equal(f.rendered[0][2].body, body);
});

test("HTTP 200 action errors are handed to the panel with their alert intact", async () => {
  const errorPage = '<div data-gateway-page="Gateway action failed"><p role="alert">Request expired.</p></div>';
  const f = fixture(async () => response(errorPage, origin + "/admin/gateway/action"));
  await f.controller.load("/admin/gateway/action", { method: "POST", body: formBody([["kind", "approve"]]) });
  assert.equal(f.rendered[0][0], errorPage);
  assert.equal(f.rendered[0][1], origin + "/admin/gateway/action");
});

test("permission errors leave the previous view in place and report the failure", async () => {
  const f = fixture(async () => ({ ok: false, status: 403 }));
  await f.controller.load("/admin/gateway");
  assert.equal(f.rendered.length, 0);
  assert.match(f.failures[0], /permission/);
});

test("the shared API's sign-out result does not produce a stale panel error", async () => {
  const f = fixture(async () => { throw new Error("signed out"); });
  await f.controller.load("/admin/gateway");
  assert.deepEqual(f.rendered, []);
  assert.deepEqual(f.failures, []);
});

test("an incompatible page response reports an error instead of a successful save", async () => {
  const errors = [];
  const controller = createRequests({
    request: async () => response("missing slot"), pending() {},
    render() { throw new Error("Reload Lore and try again."); },
    fail: (message) => errors.push(message),
  });
  await controller.load("/admin/gateway");
  assert.deepEqual(errors, ["Reload Lore and try again."]);
});

const { operationFields } = require("../assets/gateway.js");
test("switching typed operations excludes stale fields and never accepts raw API paths", () => {
  assert.deepEqual(operationFields("github_write", "create_issue"), ["title", "body"]);
  assert.deepEqual(operationFields("github_write", "put_file"), ["path", "content", "message", "sha"]);
  assert.deepEqual(operationFields("cloudflare_dns_write", "delete"), ["record_id"]);
  assert.deepEqual(operationFields("github_read", "file"), ["path"]);
  assert.deepEqual(operationFields("github_read", "info"), []);
  assert.deepEqual(operationFields("task_start", ""), ["message"]);
  assert.deepEqual(operationFields("unrecognized", "arbitrary"), []);
  for (const cap of ["github_write", "dokploy_deploy", "cloudflare_dns_write"]) {
    assert.deepEqual(operationFields(cap, "raw_api"), []);
  }
});
