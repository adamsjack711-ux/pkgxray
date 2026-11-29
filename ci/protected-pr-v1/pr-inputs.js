"use strict";

// Read exact Git blobs as data. No checkout, filters, package execution or fetch.
const fs = require("node:fs/promises");
const path = require("node:path");
const crypto = require("node:crypto");
const { execFile } = require("node:child_process");
const { promisify } = require("node:util");
const execute = promisify(execFile);
const COMMIT = /^[a-f0-9]{40}$/;
const MAX_BLOB = 8 * 1024 * 1024;
const MAX_REPOSITORY_ENTRIES = 100000;
const INPUT = "PR_REVIEW_INPUT_INVALID", INVALID_COMMIT = "PR_REVIEW_COMMIT_INVALID";
const GIT = "/usr/bin/git";
const ENV = Object.freeze({
  PATH: "/usr/bin:/bin", LANG: "C", LC_ALL: "C",
  GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_SYSTEM: "/dev/null", GIT_CONFIG_GLOBAL: "/dev/null",
  GIT_NO_REPLACE_OBJECTS: "1", GIT_OPTIONAL_LOCKS: "0", GIT_NO_LAZY_FETCH: "1",
  GIT_ATTR_NOSYSTEM: "1", GIT_TERMINAL_PROMPT: "0", GIT_ALLOW_PROTOCOL: "", GIT_PROTOCOL_FROM_USER: "0"
});
function fail(reason) { const error = new Error(reason); error.reason = reason; throw error; }
function objectId(type, bytes) { return crypto.createHash("sha1").update(`${type} ${bytes.length}\0`).update(bytes).digest("hex"); }
async function git(repository, args, maxBuffer = MAX_BLOB + 4096) {
  const { stdout } = await execute(GIT, ["--no-pager", "--no-replace-objects", "--literal-pathspecs",
    "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", "-c", "core.pager=cat", "-c", "core.attributesFile=/dev/null",
    "--git-dir", repository, ...args], { env: { ...ENV }, encoding: "buffer", shell: false, timeout: 15000, maxBuffer, windowsHide: true });
  return stdout;
}

async function inspectRepository(repository) {
  if (typeof repository !== "string" || !repository || repository.includes("\0")) fail(INPUT);
  const initial = await fs.lstat(repository);
  if (!initial.isDirectory() || initial.isSymbolicLink()) fail(INPUT);
  const root = await fs.realpath(repository);
  // Bare repository metadata must stay inside this independently supplied root.
  // Reject redirection files even if empty, rather than interpreting their data.
  const forbidden = new Set(["commondir", "gitdir", "config.worktree", "objects/info/alternates", "objects/info/http-alternates", "info/grafts"]);
  let count = 0;
  async function walk(directory, prefix, depth) {
    if (depth > 32) fail(INPUT);
    for (const entry of await fs.readdir(directory, { withFileTypes: true })) {
      if (++count > MAX_REPOSITORY_ENTRIES) fail(INPUT);
      const relative = prefix + entry.name, file = path.join(directory, entry.name);
      if (forbidden.has(relative) || relative.endsWith(".promisor") || entry.isSymbolicLink()) fail(INPUT);
      const stat = await fs.lstat(file);
      if (stat.isSymbolicLink() || (!stat.isDirectory() && (!stat.isFile() || stat.nlink !== 1))) fail(INPUT);
      if (stat.isDirectory()) await walk(file, relative + "/", depth + 1);
    }
  }
  await walk(root, "", 0);
  for (const name of ["HEAD", "config"]) if (!(await fs.lstat(path.join(root, name))).isFile()) fail(INPUT);
  if (!(await fs.lstat(path.join(root, "objects"))).isDirectory()) fail(INPUT);
  // --no-includes applies to this local-config query before object commands
  // can consume any repository config. Values are never emitted or executed.
  const config = await git(root, ["config", "--no-includes", "--file", path.join(root, "config"), "--null", "--list"], 1024 * 1024);
  for (const item of config.toString("utf8").split("\0").filter(Boolean)) {
    const key = item.split("\n", 1)[0].toLowerCase();
    if (key === "include.path" || key.startsWith("includeif.") || key === "extensions.partialclone" || key === "extensions.worktreeconfig" ||
        /^remote\..*\.promisor$/.test(key) || /^remote\..*\.partialclonefilter$/.test(key)) fail(INPUT);
  }
  if ((await git(root, ["rev-parse", "--show-object-format"], 1024)).toString("utf8").trim() !== "sha1" ||
      (await git(root, ["rev-parse", "--is-bare-repository"], 1024)).toString("utf8").trim() !== "true") fail(INPUT);
  return root;
}

async function readProjectAtCommit(options) {
  if (!options || typeof options.commit !== "string" || options.commit.length !== 40 || !COMMIT.test(options.commit)) fail(INVALID_COMMIT);
  let repository;
  try { repository = await inspectRepository(options.repository); }
  catch { fail(INPUT); }
  let rootTree;
  try {
    if ((await git(repository, ["cat-file", "-t", options.commit], 1024)).toString("utf8").trim() !== "commit") fail(INVALID_COMMIT);
    const commitBytes = await git(repository, ["cat-file", "commit", options.commit], MAX_BLOB);
    if (objectId("commit", commitBytes) !== options.commit) fail(INVALID_COMMIT);
    const match = /^tree ([a-f0-9]{40})\n$/.exec(commitBytes.subarray(0, 46).toString("ascii"));
    if (!match) fail(INVALID_COMMIT);
    rootTree = match[1];
  } catch { fail(INVALID_COMMIT); }
  try {
    const treeBytes = await git(repository, ["cat-file", "tree", rootTree], MAX_BLOB);
    if (objectId("tree", treeBytes) !== rootTree) fail(INPUT);
    const tree = await git(repository, ["ls-tree", "-z", rootTree, "--", "package.json", "package-lock.json"], 4096);
    const found = new Map();
    for (const record of tree.toString("utf8").split("\0").filter(Boolean)) {
      const match = /^(100644|100755) blob ([a-f0-9]{40})\t(package\.json|package-lock\.json)$/.exec(record);
      if (!match || found.has(match[3])) fail(INPUT);
      found.set(match[3], match[2]);
    }
    if (found.size !== 2) fail(INPUT);
    const blobs = {};
    for (const [name, oid] of found) {
      const sizeText = (await git(repository, ["cat-file", "-s", oid], 1024)).toString("utf8").trim();
      if (!/^(?:0|[1-9]\d*)$/.test(sizeText) || !Number.isSafeInteger(Number(sizeText)) || Number(sizeText) > MAX_BLOB) fail(INPUT);
      const bytes = await git(repository, ["cat-file", "blob", oid], MAX_BLOB);
      if (bytes.length !== Number(sizeText) || objectId("blob", bytes) !== oid) fail(INPUT);
      blobs[name] = bytes;
    }
    return { manifestBytes: blobs["package.json"], lockBytes: blobs["package-lock.json"], manifestBlob: found.get("package.json"), lockBlob: found.get("package-lock.json") };
  } catch { fail(INPUT); }
}

module.exports = { readProjectAtCommit };
