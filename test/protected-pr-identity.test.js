"use strict";
const test = require("node:test"), assert = require("node:assert/strict");
const fs = require("node:fs/promises"), path = require("node:path"), os = require("node:os");
const { SECURITY_FILES, scannerBuildId, controllerBuildId } = require("../ci/protected-pr-v1/identity");
const artifact = require("../src/artifact");
const ROOT = path.resolve(__dirname, "..");

async function fixture(t) {
  const temporary = await fs.mkdtemp(path.join(os.tmpdir(), "pkgxray-pr-identity-"));
  t.after(() => fs.rm(temporary, { recursive: true, force: true }));
  const root = path.join(temporary, "scanner");
  for (const directory of ["src", "bin", "components/compose/src", "components/compose/bin"]) await fs.mkdir(path.join(root, directory), { recursive: true });
  for (const [file, text] of [["package.json", "{}"], ["src/a.js", "throw Error('fixture must never be imported');"], ["bin/a.js", "inert CLI bytes"], ["components/compose/src/a.js", "inert Compose source"], ["components/compose/bin/a.js", "inert Compose CLI"], ["components/compose/package.json", "{}"], ["components/compose/LICENSE", "inert license"]]) await fs.writeFile(path.join(root, file), text);
  for (const file of SECURITY_FILES) {
    await fs.mkdir(path.dirname(path.join(root, file)), { recursive: true });
    await fs.writeFile(path.join(root, file), "inert controller fixture: " + file);
  }
  return { temporary, root };
}

test("independent scanner identity equals regular fixture and live scanner build identities", async t => {
  const f = await fixture(t);
  assert.equal(scannerBuildId(f.root), artifact.computeBuildId(f.root));
  assert.equal(scannerBuildId(ROOT), artifact.BUILD_ID);
});

test("scanner starting roots cannot alias writable source or Compose directories", async t => {
  for (const relative of ["src", "bin", "components/compose", "components"]) {
    const f = await fixture(t), target = path.join(f.temporary, "outside");
    await fs.rename(path.join(f.root, relative), target);
    await fs.symlink(target, path.join(f.root, relative));
    assert.throws(() => scannerBuildId(f.root), /Untrusted component/);
  }
});

test("controller parent directories cannot alias external same-byte files", async t => {
  for (const relative of ["ci", "ci/protected-pr-v1", ".github", ".github/action"]) {
    const f = await fixture(t), target = path.join(f.temporary, "outside");
    await fs.rename(path.join(f.root, relative), target);
    await fs.symlink(target, path.join(f.root, relative));
    assert.throws(() => controllerBuildId(f.root), /Untrusted component/);
  }
});

test("Action adapter and root Action definition independently change the controller identity", async t => {
  assert.equal(SECURITY_FILES.length, 7);
  for (const relative of [".github/action/run.js", "action.yml"]) {
    assert.ok(SECURITY_FILES.includes(relative));
    const f = await fixture(t), original = controllerBuildId(f.root);
    await fs.appendFile(path.join(f.root, relative), "\ninert changed bytes\n");
    assert.notEqual(controllerBuildId(f.root), original);
  }
});

test("selected security files cannot be symlinked or share a hard-linked inode", async t => {
  for (const kind of ["symlink", "hardlink"]) {
    const f = await fixture(t), file = path.join(f.root, "action.yml"), target = path.join(f.temporary, "outside-file");
    if (kind === "symlink") { await fs.rename(file, target); await fs.symlink(target, file); }
    else await fs.link(file, target);
    assert.throws(() => controllerBuildId(f.root), /Untrusted component/);
  }
});

test("component root itself cannot be a symlink", async t => {
  const f = await fixture(t), alias = path.join(f.temporary, "alias");
  await fs.symlink(f.root, alias);
  assert.throws(() => scannerBuildId(alias), /Untrusted component root/);
  assert.throws(() => controllerBuildId(alias), /Untrusted component root/);
});
