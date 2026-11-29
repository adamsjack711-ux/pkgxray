"use strict";
const test = require("node:test"), assert = require("node:assert/strict");
const fs = require("node:fs/promises"), os = require("node:os"), path = require("node:path");
const { execFileSync } = require("node:child_process");
const read = options => require("../ci/protected-pr-v1/pr-inputs").readProjectAtCommit(options);
const env = { PATH: "/usr/bin:/bin", GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_SYSTEM: "/dev/null", GIT_CONFIG_GLOBAL: "/dev/null", GIT_AUTHOR_NAME: "Fixture", GIT_AUTHOR_EMAIL: "fixture@invalid", GIT_COMMITTER_NAME: "Fixture", GIT_COMMITTER_EMAIL: "fixture@invalid", GIT_AUTHOR_DATE: "2026-01-01T00:00:00Z", GIT_COMMITTER_DATE: "2026-01-01T00:00:00Z" };
function git(repository, args, input) { return execFileSync("/usr/bin/git", ["--git-dir", repository, ...args], { env, input, maxBuffer: 16 * 1024 * 1024, stdio: ["pipe", "pipe", "pipe"] }); }
async function fixture(t) {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "pkgxray-pr-inputs-")); t.after(() => fs.rm(root, { recursive: true, force: true }));
  const repository = path.join(root, "repository.git");
  execFileSync("/usr/bin/git", ["init", "--bare", repository], { env, stdio: "pipe" });
  const manifestBytes = Buffer.from('{"name":"fixture-project","version":"1.0.0"}\n');
  const lockBytes = Buffer.from('{"lockfileVersion":3,"packages":{}}\n');
  function commit(files = { "package.json": { bytes: manifestBytes }, "package-lock.json": { bytes: lockBytes } }) {
    const entries = Object.entries(files).sort(([a], [b]) => a.localeCompare(b)).map(([name, item]) => {
      const type = item.type || "blob", mode = item.mode || "100644";
      const oid = item.oid || git(repository, ["hash-object", "-w", "--stdin"], item.bytes).toString().trim();
      return `${mode} ${type} ${oid}\t${name}\n`;
    });
    const tree = git(repository, ["mktree"], entries.join("")).toString().trim();
    return git(repository, ["commit-tree", tree, "-m", "inert fixture"]).toString().trim();
  }
  return { root, repository, manifestBytes, lockBytes, commit, sha: commit() };
}
async function refused(options, reason) { await assert.rejects(read(options), e => e.reason === reason && e.message === reason); }
async function inventory(root) {
  const rows = [];
  async function walk(dir, prefix = "") {
    for (const entry of await fs.readdir(dir, { withFileTypes: true })) {
      const rel = prefix + entry.name, file = path.join(dir, entry.name);
      if (entry.isDirectory()) await walk(file, rel + "/");
      else if (entry.isFile()) rows.push([rel, (await fs.readFile(file)).toString("base64")]);
      else rows.push([rel, "nonregular"]);
    }
  }
  await walk(root); return rows.sort(([a], [b]) => a.localeCompare(b));
}

test("reads exact root blobs from a pinned commit without mutation or checkout", async t => {
  const f = await fixture(t), before = await inventory(f.repository), result = await read({ repository: f.repository, commit: f.sha });
  assert.deepEqual(result.manifestBytes, f.manifestBytes); assert.deepEqual(result.lockBytes, f.lockBytes);
  assert.match(result.manifestBlob, /^[a-f0-9]{40}$/); assert.match(result.lockBlob, /^[a-f0-9]{40}$/);
  assert.deepEqual(await inventory(f.repository), before);
});

test("preserves binary blob bytes and accepts regular executable mode without executing", async t => {
  const f = await fixture(t), bytes = Buffer.from([0, 255, 13, 10, 123, 125, 0]);
  const sha = f.commit({ "package.json": { bytes, mode: "100755" }, "package-lock.json": { bytes: f.lockBytes } });
  assert.deepEqual((await read({ repository: f.repository, commit: sha })).manifestBytes, bytes);
});

test("refspecs, flags, abbreviated IDs, uppercase and malformed commit inputs are rejected", async t => {
  const f = await fixture(t);
  for (const commit of ["HEAD", f.sha.slice(0, 12), f.sha.toUpperCase(), f.sha + "\n", f.sha + "\r\n", f.sha + ":package.json", "--help", "../object", "a".repeat(64), "a".repeat(39), null]) await refused({ repository: f.repository, commit }, "PR_REVIEW_COMMIT_INVALID");
});

test("missing commits and noncommit objects fail with the commit reason", async t => {
  const f = await fixture(t), blob = git(f.repository, ["hash-object", "-w", "--stdin"], "inert").toString().trim();
  for (const commit of ["0".repeat(40), blob]) await refused({ repository: f.repository, commit }, "PR_REVIEW_COMMIT_INVALID");
});

test("missing root inputs, trees, symlinks and submodules are unsupported", async t => {
  const f = await fixture(t), tree = git(f.repository, ["mktree"], "").toString().trim();
  for (const packageEntry of [null, { bytes: "../outside", mode: "120000" }, { oid: f.sha, type: "commit", mode: "160000" }, { oid: tree, type: "tree", mode: "040000" }]) {
    const files = { "package-lock.json": { bytes: f.lockBytes } }; if (packageEntry) files["package.json"] = packageEntry;
    await refused({ repository: f.repository, commit: f.commit(files) }, "PR_REVIEW_INPUT_INVALID");
  }
});

test("8 MiB boundary is supported and oversized blobs fail closed", async t => {
  const f = await fixture(t);
  const exact = Buffer.alloc(8 * 1024 * 1024, 120);
  const sha = f.commit({ "package.json": { bytes: exact }, "package-lock.json": { bytes: f.lockBytes } });
  assert.equal((await read({ repository: f.repository, commit: sha })).manifestBytes.length, exact.length);
  const oversized = f.commit({ "package.json": { bytes: Buffer.alloc(exact.length + 1, 120) }, "package-lock.json": { bytes: f.lockBytes } });
  await refused({ repository: f.repository, commit: oversized }, "PR_REVIEW_INPUT_INVALID");
});

test("hooks, external filters, pager, fsmonitor and SSH config never execute", async t => {
  const f = await fixture(t), marker = path.join(f.root, "TRAP-RAN"), trap = path.join(f.root, "trap.sh");
  await fs.writeFile(trap, `#!/bin/sh\nprintf benign > '${marker}'\n`, { mode: 0o700 });
  const hooks = path.join(f.root, "hooks"); await fs.mkdir(hooks);
  for (const hook of ["post-checkout", "post-merge", "post-index-change", "pre-auto-gc"]) await fs.copyFile(trap, path.join(hooks, hook));
  for (const [key, value] of [["core.hooksPath", hooks], ["core.sshCommand", trap], ["core.fsmonitor", trap], ["core.pager", trap], ["filter.evil.smudge", trap], ["filter.evil.clean", trap], ["filter.evil.required", "true"]]) git(f.repository, ["config", key, value]);
  const sha = f.commit({ "package.json": { bytes: f.manifestBytes }, "package-lock.json": { bytes: f.lockBytes }, ".gitattributes": { bytes: "package.json filter=evil\n" } });
  const result = await read({ repository: f.repository, commit: sha });
  assert.deepEqual(result.manifestBytes, f.manifestBytes); await assert.rejects(fs.stat(marker), { code: "ENOENT" });
});

test("replace refs cannot substitute the selected commit", async t => {
  const f = await fixture(t), other = f.commit({ "package.json": { bytes: "replacement bytes" }, "package-lock.json": { bytes: f.lockBytes } });
  git(f.repository, ["replace", f.sha, other]);
  assert.deepEqual((await read({ repository: f.repository, commit: f.sha })).manifestBytes, f.manifestBytes);
});

test("inherited Git repository, alternate object, PATH and preload settings are not consumed", async t => {
  const f = await fixture(t), other = await fixture(t), before = { ...process.env };
  other.sha = other.commit({ "package.json": { bytes: "different foreign bytes" }, "package-lock.json": { bytes: other.lockBytes } });
  const marker = path.join(f.root, "ENV-TRAP-RAN"), fake = path.join(f.root, "git");
  await fs.writeFile(fake, `#!/bin/sh\nprintf benign > '${marker}'\n`, { mode: 0o700 });
  Object.assign(process.env, { GIT_DIR: other.repository, GIT_WORK_TREE: other.root, GIT_OBJECT_DIRECTORY: path.join(other.repository, "objects"), GIT_ALTERNATE_OBJECT_DIRECTORIES: path.join(other.repository, "objects"), GIT_CONFIG_COUNT: "1", GIT_CONFIG_KEY_0: "core.bare", GIT_CONFIG_VALUE_0: "false", GIT_SSH_COMMAND: fake, GIT_ASKPASS: fake, NODE_OPTIONS: "--require /untrusted/preload.js", PATH: f.root });
  try {
    assert.deepEqual((await read({ repository: f.repository, commit: f.sha })).manifestBytes, f.manifestBytes);
    await assert.rejects(fs.stat(marker), { code: "ENOENT" });
    await refused({ repository: f.repository, commit: other.sha }, "PR_REVIEW_COMMIT_INVALID");
  } finally { for (const key of Object.keys(process.env)) if (!(key in before)) delete process.env[key]; Object.assign(process.env, before); }
});

test("alternates, grafts and redirecting repository metadata fail closed", async t => {
  for (const name of ["objects/info/alternates", "objects/info/http-alternates", "info/grafts", "commondir", "gitdir"]) {
    const f = await fixture(t); await fs.mkdir(path.dirname(path.join(f.repository, name)), { recursive: true });
    await fs.writeFile(path.join(f.repository, name), f.root + "/outside\n");
    await refused({ repository: f.repository, commit: f.sha }, "PR_REVIEW_INPUT_INVALID");
  }
});

test("included config, partial clones and promisor object packs are unsupported", async t => {
  for (const kind of ["include", "partial", "promisor"]) {
    const f = await fixture(t);
    if (kind === "include") git(f.repository, ["config", "include.path", path.join(f.root, "outside-config")]);
    if (kind === "partial") git(f.repository, ["config", "extensions.partialClone", "origin"]);
    if (kind === "promisor") await fs.writeFile(path.join(f.repository, "objects/pack/fixture.promisor"), "");
    await refused({ repository: f.repository, commit: f.sha }, "PR_REVIEW_INPUT_INVALID");
  }
});

test("symlinked object paths and nonbare repositories are refused", async t => {
  const f = await fixture(t); await fs.symlink(f.root, path.join(f.repository, "objects/ff"));
  await refused({ repository: f.repository, commit: f.sha }, "PR_REVIEW_INPUT_INVALID");
  const other = await fixture(t); git(other.repository, ["config", "core.bare", "false"]);
  await refused({ repository: other.repository, commit: other.sha }, "PR_REVIEW_INPUT_INVALID");
});

test("SHA256 repositories remain explicitly unsupported in v1", async t => {
  const f = await fixture(t), repository = path.join(f.root, "sha256.git");
  execFileSync("/usr/bin/git", ["init", "--bare", "--object-format=sha256", repository], { env, stdio: "pipe" });
  await refused({ repository, commit: "0".repeat(40) }, "PR_REVIEW_INPUT_INVALID");
});

test("corrupt loose commit, tree and blob payloads cannot impersonate their object IDs", async t => {
  const zlib = require("node:zlib");
  for (const kind of ["commit", "tree", "blob"]) {
    const f = await fixture(t);
    const oid = kind === "commit" ? f.sha : git(f.repository, ["rev-parse", f.sha + (kind === "tree" ? "^{tree}" : ":package.json")]).toString().trim();
    const file = path.join(f.repository, "objects", oid.slice(0, 2), oid.slice(2));
    const original = zlib.inflateSync(await fs.readFile(file)), split = original.indexOf(0);
    let body = original.subarray(split + 1);
    if (kind === "tree") {
      body = Buffer.from(body); body[body.length - 1] ^= 1;
    } else body = Buffer.concat([body, Buffer.from(" altered")]);
    await fs.chmod(file, 0o600);
    await fs.writeFile(file, zlib.deflateSync(Buffer.concat([Buffer.from(`${kind} ${body.length}\0`), body])));
    await refused({ repository: f.repository, commit: f.sha }, kind === "commit" ? "PR_REVIEW_COMMIT_INVALID" : "PR_REVIEW_INPUT_INVALID");
  }
});
