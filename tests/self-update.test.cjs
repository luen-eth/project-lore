// Run with node --test tests/self-update.test.cjs.
const test = require("node:test");
const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");

const root = join(__dirname, "..");
const html = readFileSync(join(root, "assets/admin.html"), "utf8");
const adminJs = readFileSync(join(root, "assets/admin.js"), "utf8");
const bentoJs = readFileSync(join(root, "assets/bento.js"), "utf8");
const bentoCss = readFileSync(join(root, "assets/bento.css"), "utf8");
const selfUpdateRs = readFileSync(join(root, "src/self_update.rs"), "utf8");
const dockerfile = readFileSync(join(root, "Dockerfile"), "utf8");

test("top-bar update button and dropdown menu expose self-update controls safely", () => {
  const topToolsMatch = html.match(/<div class="top-tools">[\s\S]*?<\/div>/);
  assert.ok(topToolsMatch, "missing .top-tools in admin.html");
  assert.match(
    topToolsMatch[0],
    /id="alerts"[\s\S]*?<button[^>]+id="update-toggle"[^>]+aria-controls="update-menu"/,
  );

  const menuStart = html.indexOf('<div id="update-menu"');
  const menuEnd = html.indexOf("</header>", menuStart);
  assert.ok(menuStart !== -1 && menuEnd !== -1, "missing #update-menu inside header");
  const updateMenuSlice = html.slice(menuStart, menuEnd);
  for (const id of [
    "self-update-box",
    "self-update-current",
    "self-update-status",
    "self-update-auto",
    "self-update-check",
    "self-update-apply",
  ]) {
    assert.ok(updateMenuSlice.includes(`id="${id}"`), `missing #${id} inside #update-menu`);
  }

  const backupStart = html.indexOf('<div id="backup"');
  const backupEnd = html.indexOf('<div id="profile"', backupStart);
  assert.ok(backupStart !== -1 && backupEnd !== -1);
  assert.ok(!html.slice(backupStart, backupEnd).includes("self-update-box"), "#backup must not contain #self-update-box");

  assert.match(adminJs, /"\/admin\/api\/self-update"/);
  assert.match(adminJs, /"\/admin\/api\/self-update\/check"/);
  assert.match(adminJs, /"\/admin\/api\/self-update\/apply"/);
  assert.match(adminJs, /\$\("update-toggle"\)/);
  assert.match(adminJs, /if \(ALL_PERMISSIONS\.every\(can\)\) loadSelfUpdate\(\);/);

  const renderSlice = adminJs.slice(
    adminJs.indexOf("function renderSelfUpdate("),
    adminJs.indexOf("/* A JSON request that may need a fresh sign-in"),
  );
  assert.ok(renderSlice.length > 100);
  assert.match(renderSlice, /toggle\.classList\.toggle\("has-update",\s*hasUpdate\)/);
  assert.doesNotMatch(renderSlice, /\binnerHTML\b|\bouterHTML\b|insertAdjacentHTML/);

  assert.match(bentoJs, /update:\s*\{\s*button:\s*\$\("update-toggle"\),\s*menu:\s*\$\("update-menu"\),\s*drop:\s*true\s*\}/);
  assert.match(bentoJs, /openMenu\("update"\) && typeof loadSelfUpdate === "function"/);

  assert.match(bentoCss, /#update-toggle\[hidden\]\s*\{\s*display:\s*none;\s*\}/);
  assert.match(bentoCss, /#update-toggle\.has-update\s*\{\s*color:\s*var\(--ok\);\s*\}/);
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

test("closing the top-bar menu keeps the last known update indicator", () => {
  const { runInNewContext } = require("node:vm");
  const elements = {
    "update-menu": { hidden: false },
    "update-toggle": {
      expanded: "true",
      setAttribute(name, value) {
        assert.equal(name, "aria-expanded");
        this.expanded = value;
      },
    },
  };
  const start = adminJs.indexOf("function closeUpdateMenu()");
  const end = adminJs.indexOf("function setSelfUpdateStatus(", start);
  assert.ok(start >= 0 && end > start);
  runInNewContext(adminJs.slice(start, end) + "\ncloseUpdateMenu();", {
    $: (id) => elements[id],
  });
  assert.equal(elements["update-menu"].hidden, true);
  assert.equal(elements["update-toggle"].expanded, "false");
  // Only sign-out and permission loss may clear the badge outside renderSelfUpdate.
  assert.equal(adminJs.match(/classList\.remove\("has-update"\)/g).length, 2);
  assert.match(bentoCss, /\.menu:not\(#update-menu, #alerts-menu\)\s*\{\s*left: var\(--gutter-l\)/);
});
