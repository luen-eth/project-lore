const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

// This is the same policy data consumed by runner::runs::cli_arguments.
// These checks do not start a CLI, use credentials or invoke a model.
const args = JSON.parse(fs.readFileSync(path.join(__dirname, '../assets/gateway-claude-args.json'), 'utf8'));
function value(flag) {
  const positions = args.flatMap((arg, index) => arg === flag ? [index] : []);
  assert.equal(positions.length, 1, `${flag} must have one authoritative setting`);
  return args[positions[0] + 1];
}

test('Gateway policy disables native tools, configuration discovery and prompting', () => {
  assert.equal(value('--tools'), '');
  assert.equal(value('--setting-sources'), '');
  assert.equal(value('--permission-mode'), 'dontAsk');
  for (const flag of ['--bare', '--restricted', '--disable-slash-commands']) assert.ok(args.includes(flag));
  for (const flag of ['--resume', '--continue', '--plugin-dir', '--plugin-url', '--agents', '--add-dir', '--chrome', '--ide']) {
    assert.ok(!args.includes(flag), `${flag} must not introduce tools, context or history`);
  }
  assert.ok(!args.includes('bypassPermissions'));
});

test('Gateway policy preapproves exactly its three scoped Lore tools', () => {
  const allowed = value('--allowedTools').split(',').sort();
  assert.deepEqual(allowed, ['mcp__lore__bye', 'mcp__lore__gateway_operation', 'mcp__lore__hello']);
  assert.ok(allowed.every(tool => !tool.includes('*')));
});
