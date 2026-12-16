"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs/promises");
const path = require("node:path");
const os = require("node:os");
const { scanPinnedGithubAction: scan, LIMITS } = require("../src/actions-artifact");
const { actionFixture } = require("./helpers/actions-artifact-fixture");
function transport(fixture, check = () => {}) {
  const calls = [];
  const download = async (url, destination, options) => {
    calls.push({ url, destination }); assert.equal(url, `https://codeload.github.com/fixture-owner/fixture/tar.gz/${fixture.input.revision}`);
    assert.equal(options.maxRedirects, 0); assert.equal(options.validate(url).url.href, url);
    for (const bad of [url + "?q=1", url.replace("https:", "http:"), url.replace("codeload.github.com", "github.com"), url.replace("/tar.gz/", "/tar.gz/tag/")]) assert.throws(() => options.validate(bad));
    assert.equal((await fs.stat(path.dirname(destination))).mode & 0o777, 0o700);
    await check(url, destination, options); await fs.writeFile(destination, fixture.bytes, { flag: "wx", mode: 0o600 });
  };
  return { download, calls };
}
function failure(promise, code, proofCode) { return assert.rejects(promise, error => error.code === `ACTIONS_ARTIFACT_${code}` && error.message === error.code && (!proofCode || error.proofCode === `GIT_PROOF_${proofCode}`)); }
test("root pinned archive verifies before source analysis, preserves contextual gaps and cleans private staging", { skip: process.platform === "win32" ? "Pinned Action artifact trusted tools currently support POSIX only" : false }, async () => {
  const f = actionFixture({ files: { ".github/workflows/consumer.yml": "on: pull_request_target\npermissions: write-all\njobs:\n  build:\n    steps:\n      - uses: ./decoy\n" } });
  const d = transport(f), result = await scan(f.input, {}, d.download);
  assert.equal(result.sourceCoverage.gitObjectIntegrity.selectedPathsVerified, true);
  assert.equal(result.sourceCoverage.pinnedActionArtifact.archiveSHA256Verified, true);
  assert.equal(result.sourceCoverage.pinnedActionArtifact.archiveBytes, f.bytes.length);
  assert.equal(result.sourceCoverage.pinnedActionArtifact.publisherAuthenticated, false);
  assert.equal(result.sourceCoverage.complete, false); assert.equal(result.counts.workflows, 0);
  assert.equal(result.report.findings.some(finding => finding.file.includes("consumer.yml")), false);
  assert.equal(d.calls.length, 1); await assert.rejects(fs.access(path.dirname(d.calls[0].destination)));
});
test("strict SDK root/pin/options and preview-only authorization reject before transport", async () => {
  const f = actionFixture(), never = () => assert.fail("unexpected download");
  for (const input of [{ ...f.input, actionSubdirectory: "nested" }, { ...f.input, revision: "short" }, { ...f.input, expectedArchiveSHA256: "short" }, { ...f.input, repository: "../fixture" }, { ...f.input, owner: "a/b" }, { ...f.input, url: "https://example.invalid" }, { ...f.input, gitObjectProof: undefined }]) await failure(scan(input, {}, never), "INPUT");
  for (const options of [{ sourceContext: "workspace" }, { expectedRootPath: "/tmp" }, { expectedGitRevision: f.input.revision }, { jevReview: "live" }, { downloadFile: never }, { maxFiles: 101 }, { maxArchiveBytes: LIMITS.maxArchiveBytes + 1 }, { signal: {} }, null]) await failure(scan(f.input, options, never), "INPUT");
});
test("bad archive SHA, layout, links, duplicate/case aliases and metadata ambiguity fail without fallback", { skip: process.platform === "win32" ? "Pinned Action artifact trusted tools currently support POSIX only" : false }, async () => {
  const f = actionFixture(), d = transport(f); await failure(scan({ ...f.input, expectedArchiveSHA256: "0".repeat(64) }, {}, d.download), "ARCHIVE_HASH");
  await assert.rejects(fs.access(path.dirname(d.calls[0].destination)));
  for (const fixture of [actionFixture({ prefix: "wrong-root" }), actionFixture({ files: { "action.yaml": "runs: {}" } }), actionFixture({ entries: [{ name: "fixture-" + f.input.revision + "/action.yml", type: "2", link: "/inert-outside" }] }), actionFixture({ entries: [{ name: `fixture-${f.input.revision}/action.yml`, content: "x" }, { name: `fixture-${f.input.revision}/action.yml`, content: "x" }] }), actionFixture({ entries: [{ name: `fixture-${f.input.revision}/action.yml`, content: "x" }, { name: `fixture-${f.input.revision}/ACTION.YML`, content: "x" }] }), actionFixture({ entries: [{ name: `fixture-${f.input.revision}/../action.yml`, content: "x" }] })]) {
    const wire = transport(fixture); await failure(scan(fixture.input, {}, wire.download), "ARCHIVE_LAYOUT"); await assert.rejects(fs.access(path.dirname(wire.calls[0].destination)));
  }
});
test("archive budgets and wrong Git source proofs remain categorical while original BOM bytes verify", { skip: process.platform === "win32" ? "Pinned Action artifact trusted tools currently support POSIX only" : false }, async () => {
  const f = actionFixture();
  for (const options of [{ maxArchiveBytes: 32 }, { maxExpandedBytes: 32 }, { maxEntries: 1 }]) await assert.rejects(scan(f.input, options, transport(f).download), error => /^ACTIONS_ARTIFACT_/.test(error.code));
  const changed = actionFixture({ proofFiles: { ...f.files, "dist/main.js": "const different = 2;\n" } });
  await failure(scan(changed.input, {}, transport(changed).download), "PROOF", "BLOB_HASH");
  const bom = actionFixture({ files: { "dist/main.js": "\ufeffconst inert = 1;\n" } });
  const verified = await scan(bom.input, {}, transport(bom).download);
  assert.equal(verified.sourceFiles["dist/main.js"], bom.files["dist/main.js"]);
  assert.deepEqual(Buffer.from(verified.sourceFiles["dist/main.js"]), Buffer.from(bom.files["dist/main.js"]));
  const sha = value => require("node:crypto").createHash("sha256").update(value).digest("hex");
  assert.equal(sha(verified.sourceFiles["dist/main.js"]), sha(Buffer.from(bom.files["dist/main.js"])));
  assert.equal(verified.sourceCoverage.gitObjectIntegrity.selectedPathsVerified, true);
  assert.equal(verified.sourceCoverage.gitObjectIntegrity.selectedBytes, Object.values(bom.files).reduce((sum, text) => sum + Buffer.byteLength(text), 0));
  assert.equal(verified.allowed, false);
  const strippedProof = actionFixture({ files: bom.files, proofFiles: { ...bom.files, "dist/main.js": bom.files["dist/main.js"].slice(1) } });
  await failure(scan(strippedProof.input, {}, transport(strippedProof).download), "PROOF", "BLOB_HASH");
});
test("abort and timeout stop acquisition and retain only categorical failures", { skip: process.platform === "win32" ? "Pinned Action artifact trusted tools currently support POSIX only" : false }, async () => {
  const f = actionFixture(), controller = new AbortController(); controller.abort(); await failure(scan(f.input, { signal: controller.signal }, () => assert.fail("download")), "ABORTED");
  const wait = async (_url, _destination, options) => new Promise((resolve, reject) => { options.signal.addEventListener("abort", () => reject(options.signal.reason), { once: true }); });
  await failure(scan(f.input, { artifactTimeoutMs: 20 }, wait), "TIMEOUT");
  const live = new AbortController(); const pending = scan(f.input, { signal: live.signal }, wait); setTimeout(() => live.abort(new Error("private detailed abort")), 20); await failure(pending, "ABORTED");
});
test("archive private inode/link guards reject test transport substitutions before tar", { skip: process.platform === "win32" ? "Pinned Action artifact trusted tools currently support POSIX only" : false }, async t => {
  const f = actionFixture(), outside = await fs.mkdtemp(path.join(os.tmpdir(), "pkgxray-action-link-fixture-")); t.after(() => fs.rm(outside, { recursive: true, force: true }));
  const original = path.join(outside, "original"); await fs.writeFile(original, f.bytes, { mode: 0o600 });
  for (const create of [(destination) => fs.symlink(original, destination), (destination) => fs.link(original, destination)]) await failure(scan(f.input, {}, async (url, destination, options) => { options.validate(url); await create(destination); }), "IDENTITY_CHANGED");
  assert.deepEqual(await fs.readFile(original), f.bytes);
});
test("materialized payload inventory rejects extra files, hardlinks and changed archive identity", { skip: process.platform === "win32" ? "Pinned Action artifact trusted tools currently support POSIX only" : false }, async () => {
  const f = actionFixture(), original = fs.opendir;
  for (const mutate of [async root => fs.writeFile(path.join(root, "unexpected.txt"), "inert extra"), async root => { await fs.unlink(path.join(root, "dist/main.js")); await fs.link(path.join(root, "action.yml"), path.join(root, "dist/main.js")); }, async root => fs.appendFile(path.join(path.dirname(root), "archive.tar.gz"), "inert changed compressed bytes")]) {
    let once = false;
    fs.opendir = async function(directory, ...args) { if (!once && directory.endsWith("/source") && path.basename(path.dirname(directory)).startsWith("pkgxray-action-artifact-")) { once = true; await mutate(directory); } return original.call(this, directory, ...args); };
    const wire = transport(f);
    try { await assert.rejects(scan(f.input, {}, wire.download), error => ["ACTIONS_ARTIFACT_ARCHIVE_LAYOUT", "ACTIONS_ARTIFACT_IDENTITY_CHANGED"].includes(error.code)); assert.equal(once, true); }
    finally { fs.opendir = original; }
    await assert.rejects(fs.access(path.dirname(wire.calls[0].destination)));
  }
});
test("selected-only tree proof and original-source Jev preview preserve full static report and actual policy", { skip: process.platform === "win32" ? "Pinned Action artifact trusted tools currently support POSIX only" : false }, async () => {
  const { authorizationFor } = require("../src/approval-policy");
  const { publicSurfaceResult } = require("../src/surface-scans");
  const f = actionFixture({ files: { "action.yml": "name: inert composite\nruns:\n  using: composite\n  steps:\n    - uses: ./workspace-decoy\n    - shell: bash\n      run: bash \"${{ github.action_path }}/run.sh\"\n", "run.sh": "# PXQ opaque original fixture\nprintf 'ordinary inert output'\n", "workspace-decoy/action.yml": "runs:\n  using: node20\n  main: decoy.js\n", "workspace-decoy/decoy.js": "const notSelected = 1;", ".github/workflows/maintenance.yml": "permissions: write-all\n" } });
  // The omitted unselected decoy subtree makes inventory partial while the
  // exact action metadata and anchored run.sh remain independently bindable.
  f.input.gitObjectProof.trees = f.input.gitObjectProof.trees.filter(item => item.oid === f.input.gitObjectProof.trees.at(-1).oid || !Buffer.from(item.base64, "base64").includes(Buffer.from("decoy.js")));
  const ordinary = await scan(f.input, {}, transport(f).download);
  let requests = 0;
  const preview = await scan(f.input, { jevReview: "preview", jevOptions: { apiKey: "", request: () => { requests++; assert.fail("preview transport"); } } }, transport(f).download);
  assert.equal(requests, 0); assert.equal(preview.sourceCoverage.gitObjectIntegrity.treeInventoryComplete, false);
  assert.equal(preview.sourceCoverage.workspaceRelativeReferencesUnresolved, 1);
  assert.deepEqual(Object.keys(preview.sourceFiles).sort(), ["action.yml", "run.sh"]);
  assert.deepEqual(preview.report, ordinary.report); assert.deepEqual(preview.assessment, ordinary.assessment);
  assert.deepEqual(authorizationFor(preview.report, { sourceCoverage: preview.sourceCoverage }), authorizationFor(ordinary.report, { sourceCoverage: ordinary.sourceCoverage }));
  assert.equal(preview.allowed, false); assert.equal(preview.jevReview.status, "preview");
  assert.ok(preview.jevReview.request.state.excerpts.some(excerpt => excerpt.file === "run.sh" && excerpt.text === f.files["run.sh"]));
  assert.ok(!preview.jevReview.request.state.excerpts.some(excerpt => excerpt.file.startsWith(".github/") || excerpt.file.startsWith("workspace-decoy/")));
  const publicResult = publicSurfaceResult(preview); assert.equal(Object.hasOwn(publicResult, "sourceFiles"), false);
  assert.equal(JSON.stringify(publicResult.sourceCoverage.pinnedActionArtifact).includes("run.sh"), false);
});
test("preflight rejects coercion/accessors/prototype tricks and malformed raw proof without transport", { skip: process.platform === "win32" ? "Pinned Action artifact proof preflight currently supports POSIX only" : false }, async () => {
  const f = actionFixture(), never = () => assert.fail("preflight reached download"); let getters = 0;
  for (const owner of [["fixture-owner"], 123, { toString() { getters++; return "fixture-owner"; } }]) await failure(scan({ ...f.input, owner }, {}, never), "INPUT");
  const access = { ...f.input }; Object.defineProperty(access, "owner", { enumerable: true, get() { getters++; return "fixture-owner"; } }); await failure(scan(access, {}, never), "INPUT");
  const badOptions = {}; Object.defineProperty(badOptions, "signal", { enumerable: true, get() { getters++; throw Error("private getter"); } }); await failure(scan(f.input, badOptions, never), "INPUT");
  await failure(scan(Object.assign(Object.create({ inherited: true }), f.input), {}, never), "INPUT");
  for (const gitObjectProof of [{}, { ...f.input.gitObjectProof, commitBase64: "not canonical base64" }, { ...f.input.gitObjectProof, trees: [] }]) await failure(scan({ ...f.input, gitObjectProof }, {}, never), "PROOF");
  assert.equal(getters, 0);
});
test("operator pins and raw proof are snapshotted before the trusted test transport can mutate caller objects", { skip: process.platform === "win32" ? "Pinned Action artifact trusted tools currently support POSIX only" : false }, async () => {
  const f = actionFixture(), originalInput = { ...f.input, gitObjectProof: structuredClone(f.input.gitObjectProof) }, revision = f.input.revision;
  const d = transport(f, async () => { originalInput.expectedArchiveSHA256 = "0".repeat(64); originalInput.revision = "0".repeat(40); originalInput.gitObjectProof.commitBase64 = ""; originalInput.gitObjectProof.trees.length = 0; });
  const result = await scan(originalInput, {}, d.download);
  assert.equal(result.sourceCoverage.gitObjectIntegrity.revision, revision); assert.equal(result.sourceCoverage.gitObjectIntegrity.selectedPathsVerified, true);
});
test("cleanup failures and public projection remain categorical/source-free, never grant installation", { skip: process.platform === "win32" ? "Pinned Action artifact trusted tools currently support POSIX only" : false }, async () => {
  const { publicPinnedActionArtifact } = require("../src/actions-artifact");
  const f = actionFixture(), wire = transport(f), original = fs.rm;
  fs.rm = async function(file, ...args) { if (path.basename(file).startsWith("pkgxray-action-artifact-")) throw Object.assign(Error(`private staging path ${file}`), { code: "EACCES" }); return original.call(this, file, ...args); };
  try { await failure(scan(f.input, {}, wire.download), "CLEANUP"); } finally { fs.rm = original; if (wire.calls.length) await original(path.dirname(wire.calls[0].destination), { recursive: true, force: true }); }
  const result = await scan(f.input, {}, transport(f).download); assert.equal(result.installationApproval, false); assert.equal(result.assessment.installationAuthorized, false);
  const metadata = result.sourceCoverage.pinnedActionArtifact, projected = publicPinnedActionArtifact({ ...metadata, rawProof: "private", source: "private", url: "private", publisherAuthenticated: true, repositoryVerified: true, wholeRepositoryVerified: true });
  assert.deepEqual(projected, metadata); assert.equal(JSON.stringify(projected).includes("private"), false);
  assert.equal(publicPinnedActionArtifact({ ...metadata, requested: false }).archiveSHA256Verified, false);
  assert.equal(publicPinnedActionArtifact({ ...metadata, archiveBytes: Infinity }).archiveSHA256Verified, false);
});
test("preview without explicit key never opens the operator credential file", { skip: process.platform === "win32" ? "Pinned Action artifact trusted tools currently support POSIX only" : false }, async () => {
  const nativeFs = require("node:fs"), original = nativeFs.openSync, oldKey = process.env.TYPESAFE_API_KEY, oldFile = process.env.PKGXRAY_JEV_KEY_FILE;
  delete process.env.TYPESAFE_API_KEY; process.env.PKGXRAY_JEV_KEY_FILE = "/forbidden-operator-key-fixture";
  nativeFs.openSync = function(file, ...args) { assert.notEqual(file, "/forbidden-operator-key-fixture"); return original.call(this, file, ...args); };
  try { const f = actionFixture(), result = await scan(f.input, { jevReview: "preview" }, transport(f).download); assert.equal(result.jevReview.status, "preview"); }
  finally { nativeFs.openSync = original; if (oldKey === undefined) delete process.env.TYPESAFE_API_KEY; else process.env.TYPESAFE_API_KEY = oldKey; if (oldFile === undefined) delete process.env.PKGXRAY_JEV_KEY_FILE; else process.env.PKGXRAY_JEV_KEY_FILE = oldFile; }
});
test("same-inode archive rewrite with restored bytes/mtime still fails the cross-phase ctime check", { skip: process.platform === "win32" ? "Pinned Action artifact trusted tools currently support POSIX only" : false }, async () => {
  const f = actionFixture(), original = fs.opendir, fixed = 1600000000; let before, after, once = false;
  const download = async (url, destination, options) => { options.validate(url); await fs.writeFile(destination, f.bytes, { flag: "wx", mode: 0o600 }); await fs.utimes(destination, fixed, fixed); before = await fs.stat(destination); };
  fs.opendir = async function(directory, ...args) {
    if (!once && directory.endsWith("/source") && path.basename(path.dirname(directory)).startsWith("pkgxray-action-artifact-")) {
      once = true; const archive = path.join(path.dirname(directory), "archive.tar.gz"); await fs.writeFile(archive, f.bytes, { flag: "r+" }); await fs.utimes(archive, fixed, fixed); after = await fs.stat(archive);
      assert.equal(before.ino, after.ino); assert.equal(before.size, after.size); assert.equal(before.mtimeMs, after.mtimeMs); assert.notEqual(before.ctimeMs, after.ctimeMs);
    }
    return original.call(this, directory, ...args);
  };
  try { await failure(scan(f.input, {}, download), "IDENTITY_CHANGED"); assert.equal(once, true); }
  finally { fs.opendir = original; }
});
test("large entrypoints retain default omission and require the existing explicit bounded worker opt-in", { skip: process.platform === "win32" ? "Pinned Action artifact trusted tools currently support POSIX only" : false }, async () => {
  const text = "/*" + "x".repeat(300 * 1024) + "*/\nmodule.exports = 1;\n", f = actionFixture({ files: { "dist/main.js": text } });
  const ordinary = await scan(f.input, {}, transport(f).download);
  assert.equal(ordinary.sourceCoverage.gitObjectIntegrity.selectedPathCount, 1); assert.ok(ordinary.sourceCoverage.skippedFiles > 0);
  assert.equal(Object.hasOwn(ordinary.sourceFiles, "dist/main.js"), false);
  const large = await scan(f.input, { inspectLargeEntrypoints: true }, transport(f).download);
  assert.equal(large.sourceCoverage.gitObjectIntegrity.selectedPathCount, 2); assert.equal(large.sourceCoverage.largeEntrypoints.status, "completed");
  assert.equal(large.sourceFiles["dist/main.js"], text); assert.equal(large.allowed, false); assert.equal(large.assessment.installationAuthorized, false);
});
test("lowered total deadline includes synchronous proof preparation before any staging or transport", { skip: process.platform === "win32" ? "Pinned Action artifact trusted tools currently support POSIX only" : false }, async () => {
  const proof = require("../src/git-object-proof"), prepare = proof.prepareGitObjectProof, mkdir = fs.mkdtemp, f = actionFixture();
  proof.prepareGitObjectProof = (...args) => { const end = Date.now() + 20; while (Date.now() < end) { /* trusted inert preflight delay */ } return prepare(...args); };
  fs.mkdtemp = () => assert.fail("expired preflight created staging");
  try { await failure(scan(f.input, { timeoutMs: 5 }, () => assert.fail("expired preflight acquired")), "TIMEOUT"); }
  finally { proof.prepareGitObjectProof = prepare; fs.mkdtemp = mkdir; }
});

test("Windows is rejected deterministically before staging or transport", async () => {
  const platform = Object.getOwnPropertyDescriptor(process, "platform"), mkdir = fs.mkdtemp, f = actionFixture();
  let staging = 0, requests = 0, pending;
  fs.mkdtemp = () => { staging++; assert.fail("unsupported platform created staging"); };
  try {
    Object.defineProperty(process, "platform", { ...platform, value: "win32" });
    pending = scan(f.input, {}, () => { requests++; assert.fail("unsupported platform acquired archive"); });
  } finally { Object.defineProperty(process, "platform", platform); fs.mkdtemp = mkdir; }
  await failure(pending, "INPUT"); assert.equal(staging, 0); assert.equal(requests, 0);
});
test("general at-sign archive segments admit scoped unselected inventory without widening GitHub URL names", { skip: process.platform === "win32" ? "Pinned Action artifact trusted tools currently support POSIX only" : false }, async () => {
  const f = actionFixture({ files: { "licenses/@scope/package/LICENSE": "inert scoped notice\n", "notes@v1.txt": "inert general filename\n" } });
  const result = await scan(f.input, {}, transport(f).download);
  assert.equal(result.sourceCoverage.pinnedActionArtifact.archiveSHA256Verified, true); assert.equal(result.sourceCoverage.gitObjectIntegrity.treeInventoryComplete, true);
  assert.deepEqual(Object.keys(result.sourceFiles).sort(), ["action.yml", "dist/main.js"]); assert.equal(result.sourceCoverage.gitObjectIntegrity.selectedPathCount, 2);
  assert.equal(result.allowed, false); assert.equal(result.sourceCoverage.pinnedActionArtifact.publisherAuthenticated, false);
  const never = () => assert.fail("invalid URL slug reached transport");
  for (const repository of ["@scope", "fixture@alt", "fixture%40alt", "fixture?x"]) await failure(scan({ ...f.input, repository }, {}, never), "INPUT");
  for (const owner of ["@fixture", "fixture@alt"]) await failure(scan({ ...f.input, owner }, {}, never), "INPUT");
});
test("at-sign archive support preserves unsafe spelling, case alias and link rejection", { skip: process.platform === "win32" ? "Pinned Action artifact trusted tools currently support POSIX only" : false }, async () => {
  const f = actionFixture(), prefix = `fixture-${f.input.revision}`, metadata = { name: `${prefix}/action.yml`, content: f.files["action.yml"] };
  for (const name of ["@scope:pkg", "@scope\\pkg", "@scope%2fpkg", "@scope?pkg", "@scope pkg", "@scope.", ".git/@scope", "@scope/../pkg"]) {
    const fixture = actionFixture({ entries: [metadata, { name: `${prefix}/${name}`, content: "inert unsupported spelling" }] });
    await failure(scan(fixture.input, {}, transport(fixture).download), "ARCHIVE_LAYOUT");
  }
  for (const entries of [[{ name: `${prefix}/@Scope`, content: "inert" }, { name: `${prefix}/@scope`, content: "inert" }], [{ name: `${prefix}/@scope/link`, type: "2", link: "/inert-target" }], [{ name: `${prefix}/@scope/link`, type: "1", link: `${prefix}/action.yml` }]]) {
    const fixture = actionFixture({ entries: [metadata, ...entries] }); await failure(scan(fixture.input, {}, transport(fixture).download), "ARCHIVE_LAYOUT");
  }
});
