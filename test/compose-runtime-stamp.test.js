"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

function fixture(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "pkgxray-compose-stamp-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  for (const dir of ["src", "bin", "components/compose/src", "components/compose/bin"]) {
    fs.mkdirSync(path.join(root, dir), { recursive: true });
  }
  for (const name of ["artifact.js", "bounded-queue.js", "shared-scans.js"]) {
    fs.copyFileSync(path.join(__dirname, "../src", name), path.join(root, "src", name));
  }
  for (const file of ["package.json", "components/compose/package.json", "components/compose/LICENSE",
    "components/compose/src/worker.js", "components/compose/bin/runner.js"]) {
    fs.writeFileSync(path.join(root, file), file.endsWith("package.json") ? "{}" : "original");
  }
  return { root, assertCurrentBuild: require(path.join(root, "src/shared-scans.js")).assertCurrentBuild };
}

test("a changed or added Compose runtime file invalidates loaded scanner evidence", t => {
  const { root, assertCurrentBuild } = fixture(t);
  assertCurrentBuild();
  fs.appendFileSync(path.join(root, "components/compose/src/worker.js"), " changed");
  assert.throws(assertCurrentBuild, { code: "SCANNER_CHANGED" });
});

test("a new Compose runtime file invalidates loaded scanner evidence", t => {
  const { root, assertCurrentBuild } = fixture(t);
  fs.writeFileSync(path.join(root, "components/compose/bin/new.js"), "new");
  assert.throws(assertCurrentBuild, { code: "SCANNER_CHANGED" });
});

test("non-runtime Compose notes do not invalidate loaded scanner evidence", t => {
  const { root, assertCurrentBuild } = fixture(t);
  fs.mkdirSync(path.join(root, "components/compose/research"));
  fs.writeFileSync(path.join(root, "components/compose/research/notes.md"), "notes");
  assert.doesNotThrow(assertCurrentBuild);
});

test("a Compose ancestor symlink invalidates loaded scanner evidence", { skip: process.platform === "win32" }, t => {
  const { root, assertCurrentBuild } = fixture(t);
  const original = path.join(root, "components/compose");
  const moved = path.join(root, "moved-compose");
  fs.renameSync(original, moved);
  fs.symlinkSync(moved, original, "junction");
  assert.throws(assertCurrentBuild, { code: "SCANNER_CHANGED" });
});
