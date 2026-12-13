// Run with node --test tests/self-update.test.cjs.
const test = require("node:test");
const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");

const root = join(__dirname, "..");
const html = readFileSync(join(root, "assets/admin.html"), "utf8");
const adminJs = readFileSync(join(root, "assets/admin.js"), "utf8");
const selfUpdateRs = readFileSync(join(root, "src/self_update.rs"), "utf8");
const dockerfile = readFileSync(join(root, "Dockerfile"), "utf8");

test("admin backup dialog exposes self-update controls safely", () => {
  for (const id of [
    "self-update-box",
    "self-update-current",
    "self-update-status",
    "self-update-auto",
    "self-update-check",
    "self-update-apply",
  ]) {
    assert.ok(html.includes(`id="${id}"`), `missing #${id} in admin.html`);
  }
  assert.match(adminJs, /"\/admin\/api\/self-update"/);
  assert.match(adminJs, /"\/admin\/api\/self-update\/check"/);
  assert.match(adminJs, /"\/admin\/api\/self-update\/apply"/);

  const renderSlice = adminJs.slice(
    adminJs.indexOf("function renderSelfUpdate("),
    adminJs.indexOf("/* A JSON request that may need a fresh sign-in"),
  );
  assert.ok(renderSlice.length > 100);
  assert.doesNotMatch(renderSlice, /\binnerHTML\b|\bouterHTML\b|insertAdjacentHTML/);
});

test("self-updater enforces GitHub Release integrity, ELF arch checks, and crash-loop rollback", () => {
  assert.match(selfUpdateRs, /DEFAULT_INTERVAL_SECS:\s*u64\s*=\s*3600/);
  assert.match(selfUpdateRs, /IF_NONE_MATCH/);
  assert.match(selfUpdateRs, /StatusCode::NOT_MODIFIED/);
  assert.match(selfUpdateRs, /release\.draft \|\| release\.prerelease/);
  assert.match(selfUpdateRs, /MAX_ARCHIVE_BYTES/);
  assert.match(selfUpdateRs, /u16::from_le_bytes\(\[first64\[18\],\s*first64\[19\]\]\)\s*!=\s*expected_elf_machine/);
  assert.match(selfUpdateRs, /"--version"/);
  assert.match(selfUpdateRs, /MAX_CRASH_LOOPS:\s*u32\s*=\s*2/);
  assert.match(dockerfile, /\/usr\/local\/share\/lore\/release\.json/);
  assert.match(dockerfile, /COPY build\.rs \.\//);
});
