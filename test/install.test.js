"use strict";
const nodeTest = require("node:test");
// Executable-link layout and the installation transaction are POSIX-only.
const test = (name, fn) => nodeTest(name, { skip: process.platform === "win32" }, fn);
const assert = require("node:assert/strict");
const fs = require("node:fs/promises");
const path = require("node:path");
const os = require("node:os");
const crypto = require("node:crypto");
const { execFileSync } = require("node:child_process");
const { installProject, validateLock, installEnvironment, resolveTrustedNpmCli } = require("../src/install");
const { guardExtension } = require("../src/quarantine");
const { DEFAULTS } = require("../src/config");
const { parseArgs } = require("../bin/audit");
const { runCapture } = require("../src/bounded-process");
const artifact = require("../src/artifact");

async function fixture(t, { scripts = false, bins = false } = {}) {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "pkgxray-install-test-"));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  const project = path.join(root, "project");
  await fs.mkdir(project);
  const archives = new Map();
  const packages = { "": { name: "app", version: "1.0.0", dependencies: { demo: "1.0.0" } } };
  for (const [name, dependencies] of [["demo", { transitive: "1.0.0" }], ["transitive", {}]]) {
    const dir = path.join(root, name);
    await fs.mkdir(dir);
    await fs.writeFile(path.join(dir, "package.json"), JSON.stringify({ name, version: "1.0.0", main: "index.js", dependencies, ...(bins ? { bin: { [name]: "index.js" } } : {}),
      ...(scripts ? { scripts: { postinstall: "node install.js" } } : {}) }));
    await fs.writeFile(path.join(dir, "index.js"), "module.exports = 42;\n");
    if (scripts) await fs.writeFile(path.join(dir, "install.js"), "require('fs').writeFileSync('SCRIPT-RAN', 'bad');\n");
    const archive = path.join(root, `${name}.tgz`);
    // macOS resource forks must not add unsigned AppleDouble files to fixtures.
    execFileSync("tar", ["-czf", archive, "-C", root, name], { env: { ...process.env, COPYFILE_DISABLE: '1' } });
    const bytes = await fs.readFile(archive);
    const integrity = `sha512-${crypto.createHash("sha512").update(bytes).digest("base64")}`;
    archives.set(name, archive);
    packages[`node_modules/${name}`] = { version: "1.0.0", resolved: `https://registry.npmjs.org/${name}/-/${name}-1.0.0.tgz`, integrity, dependencies, ...(bins ? { bin: { [name]: "index.js" } } : {}) };
  }
  const manifest = { ...packages[""], ...(scripts ? { scripts: { preinstall: "node -e \"process.exit(77)\"" } } : {}) };
  const lock = { name: "app", version: "1.0.0", lockfileVersion: 3, packages };
  await fs.writeFile(path.join(project, "package.json"), JSON.stringify(manifest));
  await fs.writeFile(path.join(project, "package-lock.json"), JSON.stringify(lock));
  const transport = require("../src/http-client");
  const original = transport.requestJson;
  transport.requestJson = async url => { assert.equal(url, "https://api.osv.dev/v1/query"); return {}; };
  t.after(() => { transport.requestJson = original; });
  const guard = (ref, opts) => {
    const name = ref.slice(4, ref.lastIndexOf("@"));
    return guardExtension(ref, { ...opts, artifact: { ...opts.artifact, archivePath: archives.get(name) }, githubMetadata: false, provenance: false });
  };
  return { root, project, manifest, lock, archives, guard };
}

test("enforced install uses real approved archives for direct and transitive dependencies", async t => {
  const f = await fixture(t);
  const before = await fs.readFile(path.join(f.project, "package-lock.json"));
  await fs.mkdir(path.join(f.project, "node_modules"));
  await fs.writeFile(path.join(f.project, "node_modules/old.txt"), "keep me");
  const result = await installProject(f.project, { config: DEFAULTS }, { guard: f.guard });
  assert.equal(result.installed, 2);
  for (const name of ["demo", "transitive"]) assert.equal(await fs.readFile(path.join(f.project, `node_modules/${name}/index.js`), "utf8"), "module.exports = 42;\n");
  assert.equal(await fs.readFile(path.join(result.backupPath, "old.txt"), "utf8"), "keep me");
  assert.deepEqual(await fs.readFile(path.join(f.project, "package-lock.json")), before);
  const receipt = JSON.parse(await fs.readFile(result.receiptPath));
  assert.equal(receipt.approvals.length, 2);
  assert.equal(receipt.lifecycleScripts, "disabled");
  assert.ok(!(await fs.readdir(f.project)).some(n => n.startsWith(".pkgxray-install-")));
});

test("lifecycle scripts and hostile npm configuration cannot override the installer", async t => {
  const f = await fixture(t, { scripts: true });
  await fs.writeFile(path.join(f.project, ".npmrc"), "ignore-scripts=false\noffline=false\nregistry=https://untrusted.invalid\n");
  const old = process.env.npm_config_ignore_scripts;
  process.env.npm_config_ignore_scripts = "false";
  t.after(() => { if (old === undefined) delete process.env.npm_config_ignore_scripts; else process.env.npm_config_ignore_scripts = old; });
  const config = { ...DEFAULTS, policy: "allow-review" };
  const result = await installProject(f.project, { config }, { guard: f.guard });
  assert.equal(result.installed, 2);
  for (const name of ["demo", "transitive"]) await assert.rejects(fs.stat(path.join(f.project, `node_modules/${name}/SCRIPT-RAN`)), { code: "ENOENT" });
  assert.equal(installEnvironment("/private/home").npm_config_ignore_scripts, undefined);
});

test("unbound, incomplete and modified approvals stop before npm or replacing node_modules", async t => {
  const f = await fixture(t);
  await fs.mkdir(path.join(f.project, "node_modules"));
  await fs.writeFile(path.join(f.project, "node_modules/old.txt"), "original");
  for (const modify of [s => { delete s.approval; }, s => { s.approval.sourceComplete = false; },
    s => { s.approval.schemaVersion = 1; }, s => { s.approval.authorization.mandatoryHoldReasons = ['flow-analysis-gap']; },
    s => { s.approval.artifactSha256 = "0".repeat(64); }, s => { s.approval.checks.vulnerabilities = "failed"; }]) {
    let ran = false;
    await assert.rejects(installProject(f.project, { config: DEFAULTS }, { guard: async (...args) => {
      const scan = await f.guard(...args); modify(scan); return scan;
    }, run: async () => { ran = true; } }), /refused|changed/);
    assert.equal(ran, false);
    assert.equal(await fs.readFile(path.join(f.project, "node_modules/old.txt"), "utf8"), "original");
  }
});

test("requiring provenance refuses an earlier complete approval before npm runs", async t => {
  const previous = process.env.PKGXRAY_REQUIRE_PROVENANCE;
  delete process.env.PKGXRAY_REQUIRE_PROVENANCE;
  t.after(() => {
    if (previous === undefined) delete process.env.PKGXRAY_REQUIRE_PROVENANCE;
    else process.env.PKGXRAY_REQUIRE_PROVENANCE = previous;
  });
  const f = await fixture(t);
  const oldScan = await f.guard('npm:demo@1.0.0', {
    config: DEFAULTS, keepStaging: true, quarantineRoot: path.join(f.root, 'old-scan'),
    sourceScan: true, vulnerabilityCheck: true, artifact: { integrity: f.lock.packages['node_modules/demo'].integrity }
  });
  assert.equal(oldScan.decision, 'allow');
  assert.equal(oldScan.approval.checks.source, 'completed');
  process.env.PKGXRAY_REQUIRE_PROVENANCE = '1';
  let executed = false;
  await assert.rejects(installProject(f.project, { config: DEFAULTS }, {
    guard: async () => oldScan, run: async () => { executed = true; }
  }), /lacks a complete ALLOW receipt/);
  assert.equal(executed, false, 'an earlier permissive receipt never invokes npm');
});

test("post-install mutations and project lockfile changes prevent promotion", async t => {
  const f = await fixture(t);
  await fs.mkdir(path.join(f.project, "node_modules"));
  await fs.writeFile(path.join(f.project, "node_modules/old.txt"), "original");
  for (const mutate of [async stage => fs.writeFile(path.join(stage, "node_modules/demo/index.js"), "replaced"),
    async () => fs.appendFile(path.join(f.project, "package-lock.json"), " ")]) {
    await assert.rejects(installProject(f.project, { config: DEFAULTS }, { guard: f.guard, run: async (cmd, args, opts) => {
      await runCapture(cmd, args, opts);
      await mutate(opts.spawnOptions.cwd);
    } }), /Unapproved installed bytes|changed during installation/);
    assert.equal(await fs.readFile(path.join(f.project, "node_modules/old.txt"), "utf8"), "original");
  }
});

test("rejects lockfile path escapes, missing integrity and non-registry sources", async t => {
  const f = await fixture(t);
  for (const update of [l => { l.packages["node_modules/../escape"] = l.packages["node_modules/demo"]; },
    l => { delete l.packages["node_modules/demo"].integrity; },
    l => { l.packages["node_modules/demo"].resolved = "file:../evil.tgz"; },
    l => { l.packages["node_modules/demo"].link = true; },
    l => { l.packages["node_modules/demo"].dependencies.transitive = "git+https://evil.invalid/repo"; }]) {
    const lock = structuredClone(f.lock); update(lock);
    assert.throws(() => validateLock(f.manifest, lock));
  }
  assert.throws(() => validateLock({ ...f.manifest, workspaces: ["packages/*"] }, f.lock), /workspaces/);
  assert.throws(() => parseArgs(["install", ".", "--ignore-scripts=false"]), /Unsupported install option/);
  assert.throws(() => parseArgs(["install", ".", "--no-vulnerability-check"]), /Unsupported install option/);
  assert.deepEqual(parseArgs(["install", "--format", "json"]).project, ".");
});

test("npm cannot fall back to a registry when a snapshot disappears", async t => {
  const f = await fixture(t);
  let output = "";
  await assert.rejects(installProject(f.project, { config: DEFAULTS }, { guard: f.guard, run: async (cmd, args, opts) => {
    const lock = JSON.parse(await fs.readFile(path.join(opts.spawnOptions.cwd, "package-lock.json")));
    for (const [location, entry] of Object.entries(lock.packages)) {
      if (location) await fs.rm(require("node:url").fileURLToPath(entry.resolved));
    }
    assert.ok(args.includes("--offline"));
    assert.ok(args.includes("--ignore-scripts"));
    assert.notEqual(opts.spawnOptions.env.HOME, process.env.HOME);
    try { await runCapture(cmd, args, opts); } catch (error) { output = error.message; throw error; }
  } }));
  assert.match(output, /ENOENT|ENOTCACHED|not found/i);
  await assert.rejects(fs.stat(path.join(f.project, "node_modules")), { code: "ENOENT" });
});

test("inconsistent dependency locks cannot install an unapproved missing package", async t => {
  const f = await fixture(t);
  delete f.lock.packages["node_modules/transitive"];
  await fs.writeFile(path.join(f.project, "package-lock.json"), JSON.stringify(f.lock));
  await assert.rejects(installProject(f.project, { config: DEFAULTS }, { guard: f.guard }), /exited/);
  await assert.rejects(fs.stat(path.join(f.project, "node_modules")), { code: "ENOENT" });
});

test("rejects unsafe executable links before invoking npm", async t => {
  const f = await fixture(t);
  for (const bin of [{ demo: "../../outside" }, { "../outside": "index.js" }, { demo: "/outside" }, { demo: "..\\outside" }]) {
    const lock = structuredClone(f.lock);
    lock.packages["node_modules/demo"].bin = bin;
    assert.throws(() => validateLock(f.manifest, lock), /Unsafe executable/);
  }
});

test("changed policy and concurrent installs cannot replace the existing tree", async t => {
  const f = await fixture(t);
  await fs.mkdir(path.join(f.project, ".pkgxray-install.lock"));
  await assert.rejects(installProject(f.project, {}, { guard: f.guard }), { code: "EEXIST" });
  await fs.rmdir(path.join(f.project, ".pkgxray-install.lock"));
  await assert.rejects(installProject(f.project, { config: DEFAULTS }, { guard: f.guard, run: async (...args) => {
    await runCapture(...args);
    await fs.writeFile(path.join(f.project, ".pkgxray.json"), JSON.stringify({ policy: "allow-review" }));
  } }), /policy changed/);
  await assert.rejects(fs.stat(path.join(f.project, "node_modules")), { code: "ENOENT" });
});


test("nested dependencies and executable links retain approved bytes after promotion", async t => {
  const f = await fixture(t, { bins: true });
  f.lock.packages["node_modules/demo/node_modules/transitive"] = f.lock.packages["node_modules/transitive"];
  delete f.lock.packages["node_modules/transitive"];
  await fs.writeFile(path.join(f.project, "package-lock.json"), JSON.stringify(f.lock));
  const result = await installProject(f.project, { config: DEFAULTS }, { guard: f.guard });
  assert.equal(result.installed, 2);
  assert.equal(await fs.realpath(path.join(f.project, "node_modules/.bin/demo")), path.join(result.project, "node_modules/demo/index.js"));
  assert.equal(await fs.realpath(path.join(f.project, "node_modules/demo/node_modules/.bin/transitive")), path.join(result.project, "node_modules/demo/node_modules/transitive/index.js"));
});


test("CLI installs an empty locked project and emits a receipt without network acquisition", async t => {
  const f = await fixture(t);
  const manifest = { name: "empty-app", version: "1.0.0" };
  await fs.writeFile(path.join(f.project, "package.json"), JSON.stringify(manifest));
  await fs.writeFile(path.join(f.project, "package-lock.json"), JSON.stringify({ lockfileVersion: 3, packages: { "": manifest } }));
  const stdout = await runCapture(process.execPath, [path.resolve(__dirname, "../bin/audit.js"), "install", f.project, "--format", "json"]);
  const result = JSON.parse(stdout);
  assert.equal(result.decision, "allow");
  assert.equal(result.installed, 0);
  assert.equal(JSON.parse(await fs.readFile(result.receiptPath)).lifecycleScripts, "disabled");
});

nodeTest("enforced install explicitly rejects Windows instead of silently weakening checks", { skip: process.platform !== "win32" }, async () => {
  await assert.rejects(installProject("."), /POSIX/);
});


test("project PATH shims and Node preloads cannot hijack npm installation", async t => {
  const f = await fixture(t);
  const shims = path.join(f.root, "shims");
  await fs.mkdir(shims);
  for (const name of ["npm", "node", "tar", "gzip"]) await fs.writeFile(path.join(shims, name), "#!/bin/sh\nexit 91\n", { mode: 0o755 });
  const previousPath = process.env.PATH;
  const previousOptions = process.env.NODE_OPTIONS;
  const previousTar = process.env.TAR_OPTIONS;
  process.env.PATH = `${shims}${path.delimiter}${previousPath}`;
  process.env.NODE_OPTIONS = "--require=/nonexistent/untrusted-preload.js";
  process.env.TAR_OPTIONS = "--pkgxray-invalid-tar-option";
  t.after(() => {
    if (previousPath === undefined) delete process.env.PATH; else process.env.PATH = previousPath;
    if (previousOptions === undefined) delete process.env.NODE_OPTIONS; else process.env.NODE_OPTIONS = previousOptions;
    if (previousTar === undefined) delete process.env.TAR_OPTIONS; else process.env.TAR_OPTIONS = previousTar;
  });
  const result = await installProject(f.project, { config: DEFAULTS }, { guard: f.guard });
  assert.equal(result.installed, 2);
});

test("trusted npm discovery supports split Node/npm prefixes and skips PATH shims", async t => {
  const f = await fixture(t);
  const hostile = path.join(f.root, "hostile-bin");
  const npmRoot = path.join(f.root, "trusted", "lib", "node_modules", "npm");
  const npmBin = path.join(npmRoot, "bin");
  const trustedPath = path.join(f.root, "trusted", "bin");
  await fs.mkdir(hostile);
  await fs.mkdir(npmBin, { recursive: true });
  await fs.mkdir(trustedPath, { recursive: true });
  await fs.writeFile(path.join(hostile, "npm"), "#!/bin/sh\nexit 91\n", { mode: 0o755 });
  await fs.writeFile(path.join(npmRoot, "package.json"), JSON.stringify({ name: "npm", version: "99.0.0" }));
  const cli = path.join(npmBin, "npm-cli.js");
  await fs.writeFile(cli, "#!/usr/bin/env node\n", { mode: 0o755 });
  await fs.symlink(cli, path.join(trustedPath, "npm"));
  const resolved = await resolveTrustedNpmCli(f.project, {
    execPath: path.join(f.root, "split-node", "node"),
    env: { PATH: `${hostile}${path.delimiter}${trustedPath}` }
  });
  assert.equal(resolved, await fs.realpath(cli));
});

test("trusted npm discovery rejects a project-controlled npm package", async t => {
  const f = await fixture(t);
  const npmRoot = path.join(f.project, "tools", "node_modules", "npm");
  await fs.mkdir(path.join(npmRoot, "bin"), { recursive: true });
  await fs.writeFile(path.join(npmRoot, "package.json"), JSON.stringify({ name: "npm", version: "99.0.0" }));
  const cli = path.join(npmRoot, "bin", "npm-cli.js");
  await fs.writeFile(cli, "#!/usr/bin/env node\n", { mode: 0o755 });
  await assert.rejects(resolveTrustedNpmCli(f.project, {
    execPath: path.join(f.root, "split-node", "node"),
    env: { PATH: "" }, explicit: cli
  }), /Trusted npm CLI not found/);
});

test('review promotion requires a bound choice and remembers it only for that developer', async t => {
  const f = await fixture(t, { scripts: true });
  const { ReviewDecisions, LocalReviewDecisions } = require('../src/review');
  const decisionFile = path.join(f.root, 'private', 'reviews.json');
  let reviewDecisions = new LocalReviewDecisions(decisionFile);
  const promoteTo = path.join(f.root, 'promoted');
  const opts = { config: DEFAULTS, reviewScope: 'alice',
    artifact: { integrity: f.lock.packages['node_modules/demo'].integrity }, promoteTo };
  const pending = await f.guard('npm:demo@1.0.0', { ...opts, reviewDecisions });
  assert.equal(pending.allowed, false);
  assert.equal(pending.reviewPlan.state, 'review-required');
  assert.equal(pending.reviewPlan.binding.reviewId, pending.review.id);
  assert.equal(pending.reviewPlan.escalation.to, 'user');
  assert.equal(pending.promotedPath, null);
  await assert.rejects(fs.stat(promoteTo), { code: 'ENOENT' });
  const approved = await f.guard('npm:demo@1.0.0', { ...opts, reviewDecisions,
    reviewId: pending.review.id, reviewChoice: 'Proceed' });
  assert.equal(approved.outcome, 'SAFE');
  assert.equal(approved.reviewPlan.state, 'decision-recorded');
  assert.equal(approved.reviewPlan.escalation.to, 'none');
  assert.equal(approved.approval.decision, 'review', 'shared receipt must remain unapproved');
  assert.equal(approved.promotedPath, promoteTo);
  reviewDecisions = new LocalReviewDecisions(decisionFile);
  const repeated = await f.guard('npm:demo@1.0.0', { ...opts, force: true, reviewDecisions });
  assert.equal(repeated.review.requiresDecision, false);
  const bob = await f.guard('npm:demo@1.0.0', { ...opts, promoteTo: undefined, reviewScope: 'bob', reviewDecisions });
  assert.equal(bob.review.state, 'pending');
  const newPolicy = { ...DEFAULTS, typosquat: true };
  await assert.rejects(f.guard('npm:demo@1.0.0', { ...opts, promoteTo: undefined, config: newPolicy,
    reviewDecisions, reviewId: pending.review.id, reviewChoice: 'Proceed' }), /changed/);
  const changed = await f.guard('npm:demo@1.0.0', { ...opts, promoteTo: undefined, config: newPolicy, reviewDecisions });
  assert.equal(changed.review.state, 'pending');
  assert.notEqual(changed.review.id, pending.review.id);
  const freshSession = await f.guard('npm:demo@1.0.0', { ...opts, promoteTo: undefined, reviewDecisions: new ReviewDecisions() });
  assert.equal(freshSession.allowed, false);
});

test('Decline and changed archive bytes never promote a previously reviewed artifact', async t => {
  const f = await fixture(t, { scripts: true });
  const reviews = new (require('../src/review').ReviewDecisions)();
  const target = path.join(f.root,'declined-promotion');
  const options = { config: DEFAULTS, promoteTo: target, reviewScope: 'A', reviewDecisions: reviews,
    artifact: { integrity: f.lock.packages['node_modules/demo'].integrity } };
  const pending = await f.guard('npm:demo@1.0.0', options);
  const declined = await f.guard('npm:demo@1.0.0', { ...options, reviewId: pending.review.id, reviewChoice: 'Decline' });
  assert.equal(declined.allowed, false); assert.equal(declined.outcome, 'UNSAFE');
  await assert.rejects(fs.stat(target), { code: 'ENOENT' });
  reviews.choose('A', pending.review.id, 'Proceed');
  await fs.appendFile(path.join(f.root,'demo/index.js'), '\nexports.changed = true;\n');
  execFileSync('tar', ['-czf', f.archives.get('demo'), '-C', f.root, 'demo'], { env: { ...process.env, COPYFILE_DISABLE: '1' } });
  const bytes = await fs.readFile(f.archives.get('demo'));
  options.artifact.integrity = `sha512-${crypto.createHash('sha512').update(bytes).digest('base64')}`;
  const changed = await f.guard('npm:demo@1.0.0', options);
  assert.equal(changed.allowed, false); assert.notEqual(changed.review.id, pending.review.id);
  await assert.rejects(fs.stat(target), { code: 'ENOENT' });
});

test('cancellation during promotion preparation preserves the existing destination and removes temporary copies', async t => {
  const f = await fixture(t);
  const target = path.join(f.root,'existing'); await fs.mkdir(target);
  await fs.writeFile(path.join(target,'original'),'keep');
  const controller = new AbortController(); let validations = 0;
  await assert.rejects(f.guard('npm:demo@1.0.0', { config: DEFAULTS,
    artifact: { integrity: f.lock.packages['node_modules/demo'].integrity },
    promoteTo: target, force: true, signal: controller.signal,
    validatePolicy() { if (++validations === 2) controller.abort(); }
  }), { name: 'AbortError' });
  assert.equal(await fs.readFile(path.join(target,'original'),'utf8'),'keep');
  assert.ok(!(await fs.readdir(f.root)).some(name => name.startsWith('.pkgxray-promotion-')));
});

test("safe-only install accepts only action-bound explicit reviews", async t => {
  const f = await fixture(t, { scripts: true });
  await assert.rejects(installProject(f.project, { config: DEFAULTS }, { guard: f.guard }), /refused/);
  const reviewDecisions = new (require('../src/review').ReviewDecisions)();
  for (const name of ['demo', 'transitive']) {
    const scan = await f.guard(`npm:${name}@1.0.0`, { config: DEFAULTS, reviewAction: 'install', reviewDecisions, reviewScope: 'developer', artifact: { integrity: f.lock.packages[`node_modules/${name}`].integrity } });
    assert.equal(scan.decision, 'review'); assert.equal(scan.allowed, false);
    reviewDecisions.choose('developer', scan.review.id, 'Proceed');
  }
  const result = await installProject(f.project, { config: DEFAULTS, reviewDecisions, reviewScope: 'developer' }, { guard: f.guard });
  assert.equal(result.installed, 2);
  for (const name of ['demo', 'transitive']) await assert.rejects(fs.stat(path.join(f.project, `node_modules/${name}/SCRIPT-RAN`)), { code: 'ENOENT' });
});

test("allow-review promotes an ordinary review with a bound allow receipt and unchanged raw evidence", async t => {
  const f = await fixture(t, { scripts: true });
  const target = path.join(f.root, 'policy-promoted');
  const config = { ...DEFAULTS, policy: 'allow-review' };
  const artifactInput = { integrity: f.lock.packages['node_modules/demo'].integrity };
  const pending = await f.guard('npm:demo@1.0.0', { config: DEFAULTS, promoteTo: target, artifact: artifactInput });
  assert.equal(pending.decision, 'review');
  await assert.rejects(f.guard('npm:demo@1.0.0', { config, promoteTo: target, artifact: artifactInput,
    reviewId: pending.review.id, reviewChoice: 'Proceed' }), /changed/);
  const scan = await f.guard('npm:demo@1.0.0', { config, promoteTo: target, artifact: artifactInput });
  assert.equal(scan.report.verdict, 'review'); assert.equal(scan.decision, 'allow');
  assert.equal(scan.allowed, true); assert.equal(scan.review, null); assert.equal(scan.reviewPlan, null);
  assert.equal(scan.approval.decision, 'allow');
  assert.equal(scan.approval.policySha256, artifact.fingerprint(config));
  assert.equal(scan.promotedPath, target);
  assert.equal(await fs.readFile(path.join(target, 'index.js'), 'utf8'), 'module.exports = 42;\n');
  await assert.rejects(fs.stat(path.join(target, 'SCRIPT-RAN')), { code: 'ENOENT' });
});

// Signed bundle boundary regressions reuse the real direct/transitive archives,
// complete local guard receipts, offline npm and installed-byte verifier above.
async function signedInstallFixture(t, { bundleLifetimeMs = 3600000 } = {}) {
  const f = await fixture(t, { scripts: true });
  const bundle = require('../src/bundle');
  const config = { ...DEFAULTS, policy: 'allow-review' };
  const directory = path.join(f.root, 'bundle');
  await fs.mkdir(path.join(directory, 'archives'), { recursive: true });
  const dependencies = [];
  for (const [name, archive] of f.archives) {
    const entry = f.lock.packages[`node_modules/${name}`];
    const scan = await f.guard(`npm:${name}@1.0.0`, { config, keepStaging: true,
      quarantineRoot: path.join(f.root, 'approved'), artifact: { integrity: entry.integrity } });
    assert.equal(scan.decision, 'allow');
    const digest = scan.approval.artifactSha256;
    await fs.copyFile(archive, path.join(directory, 'archives', digest + '.tgz'));
    dependencies.push({ location: `node_modules/${name}`, name, version: '1.0.0',
      resolved: entry.resolved, integrity: entry.integrity, archiveSha256: digest, approval: scan.approval });
  }
  const now = Date.now(), issuedAt = new Date(now - 1000).toISOString();
  const validUntil = new Date(now + 3600000).toISOString();
  const policy = { schemaVersion: 1, version: 'audit-await-fixture', issuedAt, validUntil,
    allowedRegistries: ['https://registry.npmjs.org'], scannerBuilds: [artifact.BUILD_ID],
    deniedNames: [], revokedArtifacts: [], approvalMaxAgeSeconds: 86400, scannerConfig: config };
  const policyFile = path.join(f.root, 'policy.json'), trustFile = path.join(f.root, 'trust.json');
  await fs.writeFile(policyFile, JSON.stringify(policy));
  const checkedPolicy = await bundle.policyAt(policyFile);
  const key = crypto.generateKeyPairSync('ed25519');
  const trust = { schemaVersion: 1, issuedAt, validUntil, revokedBundles: [], signers: { fixture: {
    status: 'active', issuedAt, validUntil, publicKey: key.publicKey.export({ type: 'spki', format: 'pem' }) } } };
  await fs.writeFile(trustFile, JSON.stringify(trust));
  const input = await bundle.inputs(f.project, checkedPolicy);
  const expiresAt = Date.now() + bundleLifetimeMs;
  const envelope = bundle.signed({ schemaVersion: 1, issuedAt, validUntil: new Date(expiresAt).toISOString(),
    manifestSha256: input.manifestSha256, lockfileSha256: input.lockfileSha256,
    policySha256: checkedPolicy.contentSha256, policyVersion: policy.version,
    scannerBuildId: artifact.BUILD_ID, dependencies }, 'fixture', key.privateKey);
  await fs.writeFile(path.join(directory, 'manifest.json'), JSON.stringify(envelope));
  await fs.mkdir(path.join(f.project, 'node_modules'));
  await fs.writeFile(path.join(f.project, 'node_modules', 'previous-install'), 'keep previous bytes');
  return { ...f, bundle, policy, trust, expiresAt,
    options: { project: f.project, bundle: directory, policy: policyFile, trust: trustFile } };
}
async function previousInstallIntact(f) {
  assert.deepEqual(await fs.readdir(path.join(f.project, 'node_modules')), ['previous-install']);
  assert.equal(await fs.readFile(path.join(f.project, 'node_modules', 'previous-install'), 'utf8'), 'keep previous bytes');
  assert.ok(!(await fs.readdir(f.project)).some(n => n === '.pkgxray-install.lock' ||
    n.startsWith('.pkgxray-install-') || n.startsWith('.pkgxray-previous-node_modules-')));
}

test('bundle install rechecks authority, raw project inputs and staged bytes after the awaited audit', async t => {
  const mutations = [
    ['policy', { reason: 'POLICY_MISMATCH' }, async f => {
      f.policy.deniedNames.push('demo'); await fs.writeFile(f.options.policy, JSON.stringify(f.policy));
    }],
    ['signer', { reason: 'SIGNER_REVOKED' }, async f => {
      f.trust.signers.fixture.status = 'revoked'; await fs.writeFile(f.options.trust, JSON.stringify(f.trust));
    }],
    ['manifest', { reason: 'PROJECT_MANIFEST_MISMATCH' }, async f => {
      const file = path.join(f.project, 'package.json'); const m = JSON.parse(await fs.readFile(file));
      m.description = 'changed during audit'; await fs.writeFile(file, JSON.stringify(m));
    }],
    ['raw lock', { reason: 'LOCKFILE_MISMATCH' }, f => fs.appendFile(path.join(f.project, 'package-lock.json'), ' ')],
    ['staged bytes', /Unapproved installed bytes/, async f => {
      const work = (await fs.readdir(f.project)).find(n => n.startsWith('.pkgxray-install-'));
      assert.ok(work); await fs.writeFile(path.join(f.project, work, 'project/node_modules/demo/index.js'), 'changed during audit');
    }]
  ];
  for (const [name, expected, mutate] of mutations) await t.test(name, async sub => {
    const f = await signedInstallFixture(sub); const events = []; let calls = 0;
    await assert.rejects(f.bundle.install({ ...f.options, onDecision: async event => {
      events.push(event.reason);
      if (event.reason === 'INSTALL_AUTHORIZED') { calls++; await mutate(f); }
    } }), expected);
    assert.equal(calls, 1); assert.ok(!events.includes('INSTALL_APPROVED'));
    await previousInstallIntact(f);
  });
});

test('verify rechecks signer revocation after its last awaited artifact audit', async t => {
  const f = await signedInstallFixture(t); let calls = 0;
  await assert.rejects(f.bundle.verify({ ...f.options, onDecision: async event => {
    assert.equal(event.reason, 'ARTIFACT_VERIFIED');
    if (++calls === 2) { f.trust.signers.fixture.status = 'revoked'; await fs.writeFile(f.options.trust, JSON.stringify(f.trust)); }
  } }), { reason: 'SIGNER_REVOKED' });
  assert.equal(calls, 2); await previousInstallIntact(f);
});

test('verify rechecks genuine wall-clock bundle expiry across the audit await', async t => {
  const f = await signedInstallFixture(t, { bundleLifetimeMs: 5000 }); let calls = 0;
  await assert.rejects(f.bundle.verify({ ...f.options, onDecision: async () => {
    if (++calls === 1) {
      const remaining = f.expiresAt - Date.now(); assert.ok(remaining > 0 && remaining <= 5000);
      await new Promise(resolve => setTimeout(resolve, remaining + 10));
      assert.ok(Date.now() >= f.expiresAt);
    }
  } }), { reason: 'BUNDLE_EXPIRED' });
  assert.equal(calls, 2); await previousInstallIntact(f);
});

test('unchanged awaited audits permit installation without extra callbacks or lifecycle scripts', async t => {
  const f = await signedInstallFixture(t); const events = [];
  const result = await f.bundle.install({ ...f.options, onDecision: async event => {
    await Promise.resolve(); events.push(event.reason);
  } });
  assert.equal(result.reason, 'INSTALL_APPROVED'); assert.equal(result.installed, 2);
  assert.deepEqual(events, ['ARTIFACT_VERIFIED', 'ARTIFACT_VERIFIED', 'ARTIFACT_VERIFIED', 'ARTIFACT_VERIFIED', 'INSTALL_AUTHORIZED']);
  for (const name of ['demo', 'transitive']) await assert.rejects(fs.stat(path.join(f.project, 'node_modules', name, 'SCRIPT-RAN')), { code: 'ENOENT' });
  assert.ok(!(await fs.readdir(f.project)).some(n => n.startsWith('.pkgxray-install-')));
});

test('a throwing final audit preserves the prior install and cleans its transaction', async t => {
  const f = await signedInstallFixture(t);
  await assert.rejects(f.bundle.install({ ...f.options, onDecision: async event => {
    if (event.reason === 'INSTALL_AUTHORIZED') throw new Error('audit unavailable');
  } }), /audit unavailable/);
  await previousInstallIntact(f);
});

test('direct installer rechecks its tree, raw lock and project policy after beforePromote', async t => {
  for (const kind of ['tree', 'lock', 'config']) await t.test(kind, async sub => {
    const f = await fixture(sub); await fs.mkdir(path.join(f.project, 'node_modules'));
    await fs.writeFile(path.join(f.project, 'node_modules', 'previous-install'), 'keep previous bytes');
    await assert.rejects(installProject(f.project, { config: DEFAULTS }, { guard: f.guard, beforePromote: async () => {
      if (kind === 'tree') {
        const work = (await fs.readdir(f.project)).find(n => n.startsWith('.pkgxray-install-'));
        await fs.writeFile(path.join(f.project, work, 'project/node_modules/demo/index.js'), 'late mutation');
      } else if (kind === 'lock') await fs.appendFile(path.join(f.project, 'package-lock.json'), ' ');
      else await fs.writeFile(path.join(f.project, '.pkgxray.json'), JSON.stringify({ schemaVersion: 1, typosquat: true }));
    } }), kind === 'tree' ? /Unapproved installed bytes/ : /changed during installation/);
    await previousInstallIntact(f);
  });
});

test('direct installer freezes an invoked beforePromote callback before it clears itself', async t => {
  const f = await fixture(t);
  await fs.mkdir(path.join(f.project, 'node_modules'));
  await fs.writeFile(path.join(f.project, 'node_modules', 'previous-install'), 'keep previous bytes');
  const deps = { guard: f.guard, beforePromote: async function () {
    assert.equal(this, deps, 'the trusted callback keeps its API receiver');
    this.beforePromote = undefined;
    const work = (await fs.readdir(f.project)).find(n => n.startsWith('.pkgxray-install-'));
    await fs.writeFile(path.join(f.project, work, 'project/node_modules/transitive/index.js'), 'late mutation');
  } };
  await assert.rejects(installProject(f.project, { config: DEFAULTS }, deps), /Unapproved installed bytes/);
  await previousInstallIntact(f);
});
