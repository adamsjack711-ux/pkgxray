"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs/promises");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const test = require("node:test");
const { normalizeTreePermissions } = require("../src/quarantine");

async function fixture(t) {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "pkgxray-permission-walk-"));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  return root;
}

test("extracted-tree normalization works without an external chmod executable", async t => {
  const root = await fixture(t);
  const emptyPath = path.join(root, "empty-path");
  const tree = path.join(root, "package");
  await fs.mkdir(emptyPath);
  await fs.mkdir(tree);
  await fs.writeFile(path.join(tree, "index.js"), "module.exports = 42;\n");
  const source = `const {normalizeTreePermissions} = require(${JSON.stringify(require.resolve("../src/quarantine"))});
    normalizeTreePermissions(process.argv[1]).catch(error => { process.stderr.write(String(error)); process.exitCode = 1; });`;
  const result = spawnSync(process.execPath, ["-e", source, tree], {
    env: { PATH: emptyPath, HOME: root, LANG: "C", LC_ALL: "C" },
    encoding: "utf8", timeout: 10000, maxBuffer: 65536
  });
  assert.equal(result.error, undefined);
  assert.equal(result.signal, null);
  assert.equal(result.status, 0, result.stderr);
  assert.equal(await fs.readFile(path.join(tree, "index.js"), "utf8"), "module.exports = 42;\n");
});

test("normalization preserves u+rX semantics for regular file executable bits", {
  skip: process.platform === "win32" ? "POSIX permission bits are required" : false
}, async t => {
  const root = await fixture(t);
  for (const [name, before, expected] of [
    ["unreadable", 0o000, 0o400],
    ["plain", 0o640, 0o640],
    ["owner-executable", 0o100, 0o500],
    ["group-executable", 0o010, 0o510],
    ["other-executable", 0o001, 0o501]
  ]) {
    const file = path.join(root, name);
    await fs.writeFile(file, "inert\n");
    await fs.chmod(file, before);
    await normalizeTreePermissions(root);
    assert.equal((await fs.lstat(file)).mode & 0o777, expected, name);
    assert.equal(await fs.readFile(file, "utf8"), "inert\n");
  }
});

test("normalization restores directory traversal before descending", {
  skip: process.platform === "win32" ? "POSIX permission bits are required" : false
}, async t => {
  const root = await fixture(t);
  const nested = path.join(root, "nested");
  await fs.mkdir(nested);
  const file = path.join(nested, "index.js");
  await fs.writeFile(file, "module.exports = 42;\n");
  await fs.chmod(file, 0o000);
  await fs.chmod(nested, 0o200);
  await normalizeTreePermissions(root);
  assert.equal((await fs.lstat(nested)).mode & 0o700, 0o700);
  assert.equal((await fs.lstat(file)).mode & 0o777, 0o400);
  assert.equal(await fs.readFile(file, "utf8"), "module.exports = 42;\n");
});

test("normalization rejects symlinks without changing the outside target", {
  skip: process.platform === "win32" ? "fixture requires POSIX symlinks and modes" : false
}, async t => {
  const root = await fixture(t);
  const tree = path.join(root, "package");
  const outside = path.join(root, "outside");
  await fs.mkdir(tree);
  await fs.writeFile(outside, "inert outside file\n");
  await fs.chmod(outside, 0o000);
  await fs.symlink(outside, path.join(tree, "alias"));
  await assert.rejects(normalizeTreePermissions(tree), /links and special files/);
  assert.equal((await fs.lstat(outside)).mode & 0o777, 0o000);
});

test("normalization rejects hardlinks before changing their shared outside inode", {
  skip: process.platform === "win32" ? "fixture requires POSIX hardlinks and modes" : false
}, async t => {
  const root = await fixture(t);
  const tree = path.join(root, "package");
  const outside = path.join(root, "outside");
  await fs.mkdir(tree);
  await fs.writeFile(outside, "inert outside file\n");
  await fs.chmod(outside, 0o000);
  await fs.link(outside, path.join(tree, "alias"));
  await assert.rejects(normalizeTreePermissions(tree), /links and special files/);
  assert.equal((await fs.lstat(outside)).mode & 0o777, 0o000);
});
