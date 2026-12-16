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
  // Exercise npm file-spec handling under spaces, URL punctuation and literal escapes.
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "pkgxray-install-test space %20 #?-"));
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
  const archiveHashes = new Map();
  for (const [name, archive] of f.archives) {
    archiveHashes.set(name, (await artifact.verifyFile(archive, f.lock.packages[`node_modules/${name}`].integrity)).sha256);
  }
  t.diagnostic(`Approved archive SHA-256: ${JSON.stringify(Object.fromEntries(archiveHashes))}`);
  let npmRoot;
  const result = await installProject(f.project, { config: DEFAULTS }, { guard: f.guard, run: async (cmd, args, opts) => {
    const stage = opts.spawnOptions.cwd;
    npmRoot = path.dirname(stage);
    assert.match(stage, /^[a-zA-Z0-9_./-]+$/);
    assert.equal((await fs.stat(npmRoot)).mode & 0o777, 0o700);
    for (const option of ["--cache=", "--userconfig=", "--globalconfig="]) {
      assert.ok(args.find(arg => arg.startsWith(option)).slice(option.length).startsWith(`${npmRoot}${path.sep}`));
    }
    assert.ok(opts.spawnOptions.env.HOME.startsWith(`${npmRoot}${path.sep}`));
    const lock = JSON.parse(await fs.readFile(path.join(stage, "package-lock.json")));
    for (const [location, entry] of Object.entries(lock.packages)) {
      if (!location) continue;
      const name = location.slice("node_modules/".length);
      const digest = archiveHashes.get(name);
      assert.equal(entry.resolved, `file:.pkgxray-archives/${digest}.tgz`);
      assert.equal((await artifact.verifyFile(path.resolve(stage, entry.resolved.slice(5)), entry.integrity)).sha256, digest);
    }
    await runCapture(cmd, args, opts);
  } });
  assert.equal(result.installed, 2);
  for (const [name, archive] of f.archives) {
    assert.equal((await artifact.verifyFile(archive, f.lock.packages[`node_modules/${name}`].integrity)).sha256, archiveHashes.get(name));
  }
  await assert.rejects(fs.stat(npmRoot), { code: "ENOENT" });
  for (const name of ["demo", "transitive"]) assert.equal(await fs.readFile(path.join(f.project, `node_modules/${name}/index.js`), "utf8"), "module.exports = 42;\n");
  assert.equal(await fs.readFile(path.join(result.backupPath, "old.txt"), "utf8"), "keep me");
  assert.deepEqual(await fs.readFile(path.join(f.project, "package-lock.json")), before);
  const receipt = JSON.parse(await fs.readFile(result.receiptPath));
  assert.equal(receipt.approvals.length, 2);
  for (const approval of receipt.approvals) assert.equal(approval.artifactSha256, archiveHashes.get(approval.name));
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
      if (location) {
        assert.ok(entry.resolved.startsWith("file:"));
        await fs.rm(path.resolve(opts.spawnOptions.cwd, entry.resolved.slice("file:".length)));
      }
    }
    assert.ok(args.includes("--offline"));
    assert.ok(args.includes("--ignore-scripts"));
    assert.notEqual(opts.spawnOptions.env.HOME, process.env.HOME);
    try { await runCapture(cmd, args, opts); } catch (error) { output = error.message; throw error; }
  } }));
  assert.match(output, /ENOENT|ENOTCACHED|not found/i);
  await assert.rejects(fs.stat(path.join(f.project, "node_modules")), { code: "ENOENT" });
});

test("URL punctuation in the configured temporary directory uses a safe private npm workspace", async t => {
  const f = await fixture(t);
  const previous = process.env.TMPDIR;
  process.env.TMPDIR = f.root;
  t.after(() => { if (previous === undefined) delete process.env.TMPDIR; else process.env.TMPDIR = previous; });
  const result = await installProject(f.project, { config: DEFAULTS }, { guard: f.guard, run: async (cmd, args, opts) => {
    assert.match(opts.spawnOptions.cwd, /^[a-zA-Z0-9_./-]+$/);
    await runCapture(cmd, args, opts);
  } });
  assert.equal(result.installed, 2);
});

test("an unsupported temporary layout refuses installation before npm and preserves the old tree", async t => {
  const f = await fixture(t);
  await fs.mkdir(path.join(f.project, "node_modules"));
  await fs.writeFile(path.join(f.project, "node_modules/old.txt"), "original");
  const previous = process.env.TMPDIR;
  const realpath = fs.realpath;
  process.env.TMPDIR = f.root;
  // Simulate a system whose /tmp alias also resolves into URL punctuation.
  fs.realpath = (file, ...args) => realpath(file === "/tmp" ? f.root : file, ...args);
  t.after(() => {
    fs.realpath = realpath;
    if (previous === undefined) delete process.env.TMPDIR; else process.env.TMPDIR = previous;
  });
  let ran = false;
  await assert.rejects(installProject(f.project, { config: DEFAULTS }, {
    guard: f.guard, run: async () => { ran = true; }
  }), /temporary directory with a URL-safe path/);
  assert.equal(ran, false);
  assert.equal(await fs.readFile(path.join(f.project, "node_modules/old.txt"), "utf8"), "original");
  assert.ok(!(await fs.readdir(f.project)).some(name => name.startsWith(".pkgxray-install-")));
});

test("changed copied bytes and copy failures cannot replace the existing tree", async t => {
  const f = await fixture(t);
  await fs.mkdir(path.join(f.project, "node_modules"));
  await fs.writeFile(path.join(f.project, "node_modules/old.txt"), "original");
  const originalCopy = fs.cp;
  t.after(() => { fs.cp = originalCopy; });
  for (const failure of ["copy", "bytes", "link"]) {
    let npmRoot;
    await assert.rejects(installProject(f.project, { config: DEFAULTS }, { guard: f.guard, run: async (cmd, args, opts) => {
      npmRoot = path.dirname(opts.spawnOptions.cwd);
      await runCapture(cmd, args, opts);
      fs.cp = async (source, destination, options) => {
        fs.cp = originalCopy;
        await assert.rejects(fs.lstat(path.join(source, ".package-lock.json")), { code: "ENOENT" });
        if (failure === "copy") throw Object.assign(new Error("test copy failure"), { code: "EIO" });
        await originalCopy(source, destination, options);
        if (failure === "bytes") await fs.writeFile(path.join(destination, "demo/index.js"), "unapproved");
        else await fs.symlink(path.join(f.root, "demo/index.js"), path.join(destination, "unapproved-link"));
      };
    } }), /test copy failure|Unapproved installed bytes|Unapproved installed link/);
    assert.equal(await fs.readFile(path.join(f.project, "node_modules/old.txt"), "utf8"), "original");
    await assert.rejects(fs.stat(npmRoot), { code: "ENOENT" });
    assert.ok(!(await fs.readdir(f.project)).some(name => name.startsWith(".pkgxray-install-")));
  }
});

test("unapproved npm output roots and oversized files stop before copying", async t => {
  const f = await fixture(t);
  await fs.mkdir(path.join(f.project, "node_modules"));
  await fs.writeFile(path.join(f.project, "node_modules/old.txt"), "original");
  const originalCopy = fs.cp;
  t.after(() => { fs.cp = originalCopy; });
  for (const failure of ["root-link", "oversized-file"]) {
    let copied = false;
    let outside;
    await assert.rejects(installProject(f.project, { config: DEFAULTS }, { guard: f.guard, run: async (cmd, args, opts) => {
      await runCapture(cmd, args, opts);
      const modules = path.join(opts.spawnOptions.cwd, "node_modules");
      if (failure === "root-link") {
        outside = path.join(f.root, "external-modules");
        await fs.rename(modules, outside);
        await fs.writeFile(path.join(outside, ".package-lock.json"), "external metadata");
        await fs.symlink(outside, modules);
      } else await fs.truncate(path.join(modules, "demo/index.js"), 512 * 1024 * 1024 + 1);
      fs.cp = async () => { copied = true; throw new Error("Unapproved output reached copying"); };
    } }), /node_modules must be a real directory|Install output byte budget exceeded/);
    fs.cp = originalCopy;
    assert.equal(copied, false);
    if (outside) assert.equal(await fs.readFile(path.join(outside, ".package-lock.json"), "utf8"), "external metadata");
    assert.equal(await fs.readFile(path.join(f.project, "node_modules/old.txt"), "utf8"), "original");
  }
});

test("npm rejects changed approved snapshot bytes before promotion", async t => {
  const f = await fixture(t);
  await fs.mkdir(path.join(f.project, "node_modules"));
  await fs.writeFile(path.join(f.project, "node_modules/old.txt"), "original");
  await assert.rejects(installProject(f.project, { config: DEFAULTS }, { guard: f.guard, run: async (cmd, args, opts) => {
    const stage = opts.spawnOptions.cwd;
    const lock = JSON.parse(await fs.readFile(path.join(stage, "package-lock.json")));
    const snapshot = path.resolve(stage, lock.packages["node_modules/demo"].resolved.slice(5));
    await fs.copyFile(f.archives.get("transitive"), snapshot);
    await runCapture(cmd, args, opts);
  } }), /EINTEGRITY|integrity/i);
  assert.equal(await fs.readFile(path.join(f.project, "node_modules/old.txt"), "utf8"), "original");
});

test("non-sticky temporary parents and ancestors are not used for npm execution", async t => {
  const f = await fixture(t);
  const shared = await fs.mkdtemp(path.join(await fs.realpath("/tmp"), "pkgxray-shared-temp-"));
  t.after(() => fs.rm(shared, { recursive: true, force: true }));
  await fs.chmod(shared, 0o777);
  const previous = process.env.TMPDIR;
  const nested = path.join(shared, "owned-private");
  await fs.mkdir(nested, { mode: 0o700 });
  t.after(() => { if (previous === undefined) delete process.env.TMPDIR; else process.env.TMPDIR = previous; });
  for (const temporary of [shared, nested]) {
    process.env.TMPDIR = temporary;
    const result = await installProject(f.project, { config: DEFAULTS }, { guard: f.guard, run: async (cmd, args, opts) => {
      assert.ok(!opts.spawnOptions.cwd.startsWith(`${shared}${path.sep}`));
      await runCapture(cmd, args, opts);
    } });
    assert.equal(result.installed, 2);
  }
});

test("cleanup failures after promotion are reported without hiding the completed install", async t => {
  const f = await fixture(t);
  await fs.mkdir(path.join(f.project, "node_modules"));
  await fs.writeFile(path.join(f.project, "node_modules/old.txt"), "original");
  const originalRemove = fs.rm;
  let npmRoot;
  t.after(async () => {
    fs.rm = originalRemove;
    if (npmRoot) await originalRemove(npmRoot, { recursive: true, force: true });
  });
  const result = await installProject(f.project, { config: DEFAULTS }, { guard: f.guard, run: async (cmd, args, opts) => {
    npmRoot = path.dirname(opts.spawnOptions.cwd);
    await runCapture(cmd, args, opts);
    fs.rm = async (target, options) => {
      if (target === npmRoot) throw Object.assign(new Error("test cleanup failure"), { code: "EACCES" });
      return originalRemove(target, options);
    };
  } });
  assert.equal(result.decision, "allow");
  assert.ok(result.backupPath, "the caller must still learn where the previous node_modules went");
  assert.match(result.cleanupIncomplete.message, /cleanup incomplete/);
  assert.deepEqual(result.cleanupIncomplete.errors, ["EACCES"]);
  assert.equal(result.cleanupIncomplete.failedOperations, 1);
  fs.rm = originalRemove;
  assert.equal(await fs.readFile(path.join(f.project, "node_modules/demo/index.js"), "utf8"), "module.exports = 42;\n");
  const names = await fs.readdir(f.project);
  assert.ok(!names.some(name => name.startsWith(".pkgxray-install-")));
  await assert.rejects(fs.stat(path.join(f.project, ".pkgxray-install.lock")), { code: "ENOENT" });
  const backup = names.find(name => name.startsWith(".pkgxray-previous-node_modules-"));
  assert.equal(await fs.readFile(path.join(f.project, backup, "old.txt"), "utf8"), "original");
});

test("a cleanup failure never replaces the real installation error", async t => {
  const f = await fixture(t);
  const originalRemove = fs.rm;
  const primary = new Error("npm ci failed for the real reason");
  let npmRoot;
  t.after(async () => {
    fs.rm = originalRemove;
    if (npmRoot) await originalRemove(npmRoot, { recursive: true, force: true });
  });
  await assert.rejects(installProject(f.project, { config: DEFAULTS }, { guard: f.guard, run: async (cmd, args, opts) => {
    npmRoot = path.dirname(opts.spawnOptions.cwd);
    fs.rm = async (target, options) => {
      if (target === npmRoot) throw Object.assign(new Error("test cleanup failure"), { code: "EACCES" });
      return originalRemove(target, options);
    };
    throw primary;
  } }), error => {
    assert.equal(error, primary);
    assert.match(error.message, /npm ci failed for the real reason/);
    assert.equal(error.cleanupErrors[0].code, "EACCES");
    return true;
  });
});

test("immutable, predecorated and primitive installation failures retain their cause and cleanup errors", async t => {
  const oldMetadata = ["earlier cleanup context"];
  const readOnly = new Error("read-only primary reason");
  Object.defineProperty(readOnly, "cleanupErrors", { value: oldMetadata });
  for (const [name, primary] of [
    ["frozen", Object.freeze(new Error("frozen primary reason"))],
    ["sealed", Object.seal(new Error("sealed primary reason"))],
    ["read-only metadata", readOnly],
    ["string", "primitive primary reason"],
    ["number", 17], ["null", null], ["undefined", undefined]
  ]) await t.test(name, async t => {
    const f = await fixture(t), originalRemove = fs.rm;
    const cleanupError = Object.assign(new Error("PRIVATE_CLEANUP_PATH/stack-marker"), { code: "EACCES" });
    let npmRoot;
    t.after(async () => {
      fs.rm = originalRemove;
      if (npmRoot) await originalRemove(npmRoot, { recursive: true, force: true });
    });
    await assert.rejects(installProject(f.project, { config: DEFAULTS }, { guard: f.guard, run: async (cmd, args, opts) => {
      npmRoot = path.dirname(opts.spawnOptions.cwd);
      fs.rm = async (target, options) => {
        if (target === npmRoot) throw cleanupError;
        return originalRemove(target, options);
      };
      throw primary;
    } }), error => {
      assert.ok(error instanceof AggregateError);
      assert.equal(error.cause, primary);
      assert.equal(Object.hasOwn(error, "cause"), true);
      assert.deepEqual(error.cleanupErrors, [cleanupError]);
      assert.deepEqual(error.errors, [cleanupError]);
      const summary = require("../src/install").cleanupFailureSummary(error);
      assert.deepEqual(summary.errors, ["EACCES"]);
      assert.equal(summary.failedOperations, 1);
      assert.ok(!JSON.stringify(summary).includes("PRIVATE_CLEANUP_PATH"));
      return true;
    });
  });
  assert.equal(readOnly.cleanupErrors, oldMetadata, "existing metadata is never replaced");
});

nodeTest("cleanup diagnostics are bounded codes and never invoke error getters", () => {
  const { cleanupFailureSummary, installationErrorMessage } = require("../src/install");
  let touched = false;
  const accessor = Object.defineProperty({}, "message", { get() { touched = true; throw Error("PRIVATE"); } });
  Object.defineProperty(accessor, "cleanupErrors", { get() { touched = true; throw Error("PRIVATE"); } });
  assert.equal(installationErrorMessage(accessor), "Installation failed");
  assert.equal(cleanupFailureSummary(accessor), null);
  assert.equal(touched, false);
  const failures = [Object.assign(new Error("PRIVATE_PATH"), { code: "EIO" }), { code: "PRIVATE/path" }];
  assert.deepEqual(cleanupFailureSummary({ cleanupErrors: failures }).errors, ["EIO", "UNKNOWN"]);
  assert.equal(cleanupFailureSummary({ cleanupErrors: Array(1000) }), null);
  assert.ok(!JSON.stringify(cleanupFailureSummary({ cleanupErrors: failures })).includes("PRIVATE"));
});

nodeTest("install CLI reports primary failure and source-free cleanup warning together", async () => {
  const installer = require("../src/install"), commands = require("../bin/cli/commands");
  const originalInstall = installer.installProject, originalWrite = process.stderr.write, oldExitCode = process.exitCode;
  const error = new Error("real install failure");
  Object.defineProperty(error, "cleanupErrors", { value: [Object.assign(new Error("PRIVATE_PATH/secret"), { code: "EACCES" })] });
  let output = "";
  installer.installProject = async () => { throw error; };
  process.stderr.write = chunk => { output += chunk; return true; };
  try {
    await commands.CONFIGURED_COMMANDS.get("install")({ project: ".", format: "text" });
    assert.equal(process.exitCode, 3);
    assert.match(output, /Installation refused: real install failure/);
    assert.match(output, /Warning: Installation cleanup incomplete/);
    assert.match(output, /EACCES/);
    assert.ok(!output.includes("PRIVATE_PATH"));
    assert.ok(!output.includes(error.stack));
  } finally {
    installer.installProject = originalInstall; process.stderr.write = originalWrite; process.exitCode = oldExitCode;
  }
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
