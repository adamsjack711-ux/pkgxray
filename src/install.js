"use strict";

const fs = require("node:fs/promises");
const path = require("node:path");
const crypto = require("node:crypto");
const os = require("node:os");
const artifact = require("./artifact");
const cfg = require("./config");
const npmRange = require("./npm-range");
const { guardExtension } = require("./quarantine");
const { runCapture } = require("./bounded-process");
const { isProxy } = require("node:util").types;

const NAME = /^(?:@[a-zA-Z0-9][a-zA-Z0-9._-]*\/)?[a-zA-Z0-9][a-zA-Z0-9._-]*$/;
const VERSION = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
const hash = bytes => crypto.createHash("sha256").update(bytes).digest("hex");
const object = value => value && typeof value === "object" && !Array.isArray(value);
const CLEANUP_MESSAGE = "Installation cleanup incomplete; private staging directories or the install lock may remain";

// Thrown values can be primitive, frozen, or have accessor properties. Keep
// diagnostics useful without invoking a caller's getters or coercion hooks.
function installationErrorMessage(error) {
  if (typeof error === "string") return error;
  if (error && ["object", "function"].includes(typeof error) && !isProxy(error)) {
    try {
      const message = Object.getOwnPropertyDescriptor(error, "message");
      if (message && Object.hasOwn(message, "value") && typeof message.value === "string") return message.value;
    } catch { /* retain a generic message and the original cause */ }
  }
  return "Installation failed";
}

function summarizeCleanupFailures(failures) {
  const errors = [];
  for (let index = 0; index < failures.length; index++) {
    const item = Object.getOwnPropertyDescriptor(failures, String(index));
    const failure = item && Object.hasOwn(item, "value") ? item.value : null;
    let code;
    if (failure && ["object", "function"].includes(typeof failure) && !isProxy(failure)) {
      const field = Object.getOwnPropertyDescriptor(failure, "code");
      if (field && Object.hasOwn(field, "value")) code = field.value;
    }
    errors.push(typeof code === "string" && /^[A-Z][A-Z0-9_]{0,31}$/.test(code) ? code : "UNKNOWN");
  }
  return { message: CLEANUP_MESSAGE, errors, failedOperations: failures.length };
}

// The cleanup routine has only three operations. CLI diagnostics expose their
// bounded error codes, never arbitrary filesystem messages, paths or stacks.
function cleanupFailureSummary(error) {
  if (!error || !["object", "function"].includes(typeof error) || isProxy(error)) return null;
  try {
    const field = Object.getOwnPropertyDescriptor(error, "cleanupErrors");
    const failures = field && Object.hasOwn(field, "value") ? field.value : null;
    if (!Array.isArray(failures) || isProxy(failures) || failures.length < 1 || failures.length > 3) return null;
    return summarizeCleanupFailures(failures);
  } catch { return null; }
}

function retainCleanupErrors(primary, failures) {
  if (primary && ["object", "function"].includes(typeof primary) && !isProxy(primary)) {
    try {
      if (Object.isExtensible(primary) && !Object.getOwnPropertyDescriptor(primary, "cleanupErrors")) {
        Object.defineProperty(primary, "cleanupErrors", { value: failures, configurable: true, writable: true });
        return primary;
      }
    } catch { /* wrapper below preserves both the original value and cleanup */ }
  }
  // Never overwrite existing metadata or fail while decorating an immutable
  // error. This rare wrapper contract retains the exact thrown value as cause.
  const wrapped = new AggregateError(failures, installationErrorMessage(primary), { cause: primary });
  Object.defineProperty(wrapped, "cleanupErrors", { value: failures });
  return wrapped;
}

function validateBin(manifest) {
  if (manifest.directories?.bin !== undefined) throw new Error("Directory-based bin declarations are not supported");
  const bins = typeof manifest.bin === "string" ? { command: manifest.bin } : manifest.bin;
  if (bins === undefined) return;
  if (!object(bins)) throw new Error("Invalid bin declaration");
  for (const [name, target] of Object.entries(bins)) {
    if (!/^[a-zA-Z0-9][a-zA-Z0-9._-]*$/.test(name) || typeof target !== "string" || !target ||
        target.includes("\\") || target.startsWith("/") || target.split("/").some(p => p === ".." || p === "node_modules") ||
        !/^(?:\.\/)?[a-zA-Z0-9_][a-zA-Z0-9_./ -]*$/.test(target)) throw new Error("Unsafe executable link declaration");
  }
}

function validateSpecs(manifest) {
  if (!object(manifest)) throw new Error("Invalid package manifest");
  validateBin(manifest);
  for (const field of ["workspaces", "overrides", "bundledDependencies", "bundleDependencies"]) {
    if (manifest[field] !== undefined) throw new Error(`Enforced install does not support ${field}`);
  }
  for (const field of ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"]) {
    if (manifest[field] === undefined) continue;
    if (!object(manifest[field])) throw new Error(`Invalid ${field}`);
    for (const [name, spec] of Object.entries(manifest[field])) {
      if (!NAME.test(name) || !npmRange.validRange(spec)) {
        throw new Error(`Only registry semver dependencies are supported: ${name}`);
      }
    }
  }
}

function validateLock(manifest, lock) {
  validateSpecs(manifest);
  if (!object(lock) || ![2, 3].includes(lock.lockfileVersion) || !object(lock.packages) || !object(lock.packages[""])) {
    throw new Error("Enforced install requires a complete npm package-lock v2 or v3");
  }
  validateSpecs(lock.packages[""]);
  const entries = [];
  for (const [location, entry] of Object.entries(lock.packages)) {
    if (!location) continue;
    const segments = location.split("node_modules/");
    if (segments.shift() !== "" || segments.some((part, i) => !NAME.test(i === segments.length - 1 ? part : part.replace(/\/$/, "")))) {
      throw new Error(`Invalid locked package path: ${location}`);
    }
    // Require exact separators: a package may nest only through node_modules.
    const names = segments.map((part, i) => i === segments.length - 1 ? part : part.slice(0, -1));
    if (names.map(n => `node_modules/${n}`).join("/") !== location) throw new Error(`Invalid locked package path: ${location}`);
    if (!object(entry) || entry.link || entry.inBundle || (!VERSION.test(entry.version) || !npmRange.validVersion(entry.version))) throw new Error(`Unsupported locked package: ${location}`);
    const name = entry.name || names.at(-1);
    if (!NAME.test(name) || name !== names.at(-1)) throw new Error("Aliases are not yet supported by enforced install");
    validateSpecs(entry);
    let url;
    try { url = new URL(entry.resolved); } catch { throw new Error(`Missing artifact URL: ${location}`); }
    if (url.protocol !== "https:" || url.username || url.password || url.hash) throw new Error(`Unsupported artifact URL: ${location}`);
    artifact.integrityEntries(entry.integrity);
    entries.push({ location, name, version: entry.version, entry });
  }
  if (entries.length > 1000) throw new Error("Enforced install is limited to 1000 locked packages");
  return entries;
}

async function readRegular(file) {
  const stat = await fs.lstat(file);
  if (!stat.isFile() || stat.size > 8 * 1024 * 1024) throw new Error(`Expected a regular file under 8 MiB: ${file}`);
  return fs.readFile(file);
}

async function inventory(root, budget, prefix = "") {
  const result = new Map();
  for (const entry of await fs.readdir(path.join(root, prefix), { withFileTypes: true })) {
    const rel = prefix ? `${prefix}/${entry.name}` : entry.name;
    if (++budget.files > 100000) throw new Error("Install file budget exceeded");
    if (entry.isDirectory()) {
      if (entry.name === "node_modules") throw new Error("Bundled node_modules are not supported by enforced install");
      for (const pair of await inventory(root, budget, rel)) result.set(...pair);
    } else if (entry.isFile()) {
      const stat = await fs.stat(path.join(root, rel));
      budget.bytes += stat.size;
      if (budget.bytes > 512 * 1024 * 1024) throw new Error("Install unpacked-byte budget exceeded");
      result.set(rel, hash(await fs.readFile(path.join(root, rel))));
    } else throw new Error(`Unsupported archive entry: ${rel}`);
  }
  return result;
}

// Trust only the installed npm executable, not project/user config, Node preload
// hooks or npm environment overrides. No arbitrary flags reach the child.
function installEnvironment(home) {
  const env = {};
  for (const key of ["SystemRoot", "WINDIR", "COMSPEC", "PATHEXT", "TMPDIR", "TEMP", "TMP"]) {
    if (process.env[key]) env[key] = process.env[key];
  }
  return { ...env, PATH: [path.dirname(process.execPath), "/usr/bin", "/bin"].join(path.delimiter), HOME: home, USERPROFILE: home, CI: "true", NO_UPDATE_NOTIFIER: "1" };
}

function within(parent, child) {
  const rel = path.relative(parent, child);
  return rel === "" || (!rel.startsWith(`..${path.sep}`) && rel !== "..");
}

async function validateNpmCli(candidate, project) {
  if (!candidate || !path.isAbsolute(candidate)) return null;
  let real;
  try { real = await fs.realpath(candidate); } catch { return null; }
  if (within(project, real) || path.basename(real) !== "npm-cli.js") return null;
  const stat = await fs.lstat(real);
  if (!stat.isFile() || stat.size > 2 * 1024 * 1024) return null;
  let cursor = path.dirname(real);
  for (let depth = 0; depth < 5; depth += 1) {
    try {
      const manifest = JSON.parse(await fs.readFile(path.join(cursor, "package.json"), "utf8"));
      if (manifest.name === "npm" && typeof manifest.version === "string") return real;
    } catch {}
    const parent = path.dirname(cursor);
    if (parent === cursor) break;
    cursor = parent;
  }
  return null;
}

// Node and npm are commonly installed together, but container images and nvm
// can expose them from different prefixes. Resolve npm without executing PATH
// shims, then authenticate the real target as npm's own npm-cli.js by walking to
// a package.json named "npm". Project-local candidates are always rejected.
async function resolveTrustedNpmCli(project, options = {}) {
  project = await fs.realpath(project);
  const env = options.env || process.env;
  const execPath = options.execPath || process.execPath;
  const candidates = [];
  if (options.explicit) candidates.push(options.explicit);
  candidates.push(path.join(path.dirname(execPath), "npm"));
  if (path.isAbsolute(env.npm_execpath || "")) candidates.push(env.npm_execpath);
  for (const directory of String(env.PATH || "").split(path.delimiter)) {
    if (directory && path.isAbsolute(directory)) candidates.push(path.join(directory, "npm"));
  }
  for (const candidate of new Set(candidates)) {
    const cli = await validateNpmCli(candidate, project);
    if (cli) return cli;
  }
  throw new Error("Trusted npm CLI not found: install npm or expose its npm-cli.js through the Node prefix, npm_execpath, or PATH");
}

async function verifyInstalled(root, packages) {
  const modules = await fs.lstat(path.join(root, "node_modules"));
  if (!modules.isDirectory() || modules.isSymbolicLink()) throw new Error("Installed node_modules must be a real directory");
  const expected = new Map();
  const installed = [];
  const skipped = [];
  for (const pkg of packages) {
    try { await fs.lstat(path.join(root, pkg.location)); }
    catch (error) {
      if (error.code === "ENOENT" && pkg.entry.optional === true) { skipped.push(pkg.location); continue; }
      throw error;
    }
    installed.push(pkg.location);
    for (const [rel, digest] of pkg.files) expected.set(`${pkg.location}/${rel}`, digest);
  }
  const seen = new Set();
  const budget = { files: 0, bytes: 0 };
  async function walk(rel) {
    for (const entry of await fs.readdir(path.join(root, rel), { withFileTypes: true })) {
      if (++budget.files > 100000) throw new Error("Install output entry budget exceeded");
      const file = `${rel}/${entry.name}`;
      const full = path.join(root, file);
      if (entry.isDirectory()) await walk(file);
      else if (entry.isSymbolicLink()) {
        const target = path.relative(root, await fs.realpath(full)).split(path.sep).join("/");
        if (path.posix.basename(rel) !== ".bin" || !expected.has(target)) throw new Error(`Unapproved installed link: ${file}`);
      } else if (entry.isFile()) {
        budget.bytes += (await fs.lstat(full)).size;
        if (budget.bytes > 512 * 1024 * 1024) throw new Error("Install output byte budget exceeded");
        if (!expected.has(file) || hash(await fs.readFile(full)) !== expected.get(file)) throw new Error(`Unapproved installed bytes: ${file}`);
        seen.add(file);
      } else throw new Error(`Unsupported installed entry: ${file}`);
    }
  }
  await walk("node_modules");
  for (const file of expected.keys()) if (!seen.has(file)) throw new Error(`Approved file missing after install: ${file}`);
  return { installed, skipped };
}

async function protectedTemporaryPath(root) {
  let cursor = root;
  // Validate every canonical ancestor; never select a parent as a temp base.
  for (let depth = 0; depth < 256; depth += 1) {
    const stat = await fs.stat(cursor);
    if (!stat.isDirectory() || (stat.uid !== 0 && stat.uid !== process.getuid()) ||
        ((stat.mode & 0o022) && !(stat.mode & 0o1000))) return false;
    const parent = path.dirname(cursor);
    if (parent === cursor) return true;
    cursor = parent;
  }
  return false;
}

// Older npm releases parse file specs relative to an unescaped cwd URL.
// Keep their entire private staging path free of URL punctuation as well as
// giving each approved archive a generated basename.
async function npmWorkspace() {
  for (const candidate of new Set([os.tmpdir(), "/tmp"])) {
    let root;
    try { root = await fs.realpath(candidate); }
    catch (error) { if (["ENOENT", "ENOTDIR", "EACCES"].includes(error.code)) continue; throw error; }
    if (!/^[a-zA-Z0-9_./-]+$/.test(root)) continue;
    // Neither the private child nor an ancestor may be renamed by another UID.
    if (!(await protectedTemporaryPath(root))) continue;
    try { return await fs.mkdtemp(path.join(root, "pkgxray-install-")); }
    catch (error) { if (!["ENOENT", "ENOTDIR", "EACCES", "EPERM", "EROFS"].includes(error.code)) throw error; }
  }
  throw new Error("Enforced install requires a temporary directory with a URL-safe path");
}

async function installProject(project = ".", options = {}, deps = {}) {
  if (process.platform === "win32") throw new Error("Enforced install currently supports POSIX npm installations only");
  project = await fs.realpath(path.resolve(project));
  const mutex = path.join(project, ".pkgxray-install.lock");
  await fs.mkdir(mutex, { mode: 0o700 }); // Exclusive; concurrent installs must fail.
  let workspace;
  let npmRoot;
  // Cleanup never replaces the outcome: a promoted install stays reported as
  // installed (with its backup path), and a failed one keeps its real error.
  const cleanup = async () => {
    const results = await Promise.allSettled([npmRoot, workspace].filter(Boolean).map(root => fs.rm(root, { recursive: true, force: true })));
    try { await fs.rmdir(mutex); } catch (error) { results.push({ status: "rejected", reason: error }); }
    return results.filter(result => result.status === "rejected").map(result => result.reason);
  };
  let result;
  try {
    for (const name of ["npm-shrinkwrap.json"]) {
      try { await fs.lstat(path.join(project, name)); }
      catch (error) { if (error.code === "ENOENT") continue; throw error; }
      throw new Error("npm-shrinkwrap.json is not yet supported by enforced install");
    }
    const manifestBytes = await readRegular(path.join(project, "package.json"));
    const lockBytes = await readRegular(path.join(project, "package-lock.json"));
    const manifest = JSON.parse(manifestBytes);
    const lock = JSON.parse(lockBytes);
    const packages = validateLock(manifest, lock);
    const initialFilePolicy = artifact.fingerprint(cfg.loadConfig({ cwd: project }).config);
    const config = options.config || cfg.loadConfig({ cwd: project }).config;
    workspace = await fs.mkdtemp(path.join(project, ".pkgxray-install-"));
    npmRoot = await npmWorkspace();
    const stage = path.join(npmRoot, "project");
    await fs.mkdir(stage);
    const archiveStage = path.join(stage, ".pkgxray-archives");
    await fs.mkdir(archiveStage);
    const guard = deps.guard || guardExtension;
    const budget = { bytes: 0, files: 0 };
    const approvals = [];
    const rewritten = { ...lock, lockfileVersion: 3 };
    delete rewritten.dependencies; // v2 legacy tree must not retain remote URLs.
    rewritten.packages = { ...lock.packages };
    let compressedBytes = 0;
    for (const pkg of packages) {
      const scan = await guard(`npm:${pkg.name}@${pkg.version}`, {
        artifact: { resolved: pkg.entry.resolved, integrity: pkg.entry.integrity },
        quarantineRoot: path.join(workspace, "quarantine"), keepStaging: true,
        config, reviewAction: 'install', reviewDecisions: options.reviewDecisions, reviewScope: options.reviewScope, typosquat: config.typosquat, vulnerabilityCheck: true, sourceScan: true, githubDiff: false
      });
      const a = scan.approval;
      const reviewed = scan.decision === 'review' && scan.allowed === true && scan.review?.choice === 'Proceed';
      if ((scan.decision !== "allow" && !reviewed) || !require("./approval-policy").receiptAuthorizes(a, { allowReview: reviewed }) || a.name !== pkg.name || a.version !== pkg.version ||
          a.scannerBuildId !== artifact.BUILD_ID || a.policySha256 !== artifact.fingerprint(config) || a.sourceComplete !== true ||
          a.checks?.source !== "completed" || a.checks?.vulnerabilities !== "completed") {
        throw new Error(`Installation refused: ${pkg.name}@${pkg.version} lacks a complete ALLOW receipt (${scan.decision || "unknown"})`);
      }
      const archive = `${scan.stagedPath}.tgz`;
      const verified = await artifact.verifyFile(archive, pkg.entry.integrity);
      if (verified.sha256 !== a.artifactSha256) throw new Error("Approved archive changed after scanning");
      compressedBytes += verified.size;
      if (compressedBytes > 512 * 1024 * 1024) throw new Error("Install archive-byte budget exceeded");
      const packageManifest = JSON.parse(await readRegular(path.join(scan.stagedPath, "package.json")));
      // Package-local dependency metadata can trigger resolution too.
      validateSpecs({ ...packageManifest, devDependencies: undefined });
      if (packageManifest.name !== pkg.name || packageManifest.version !== pkg.version) throw new Error("Approved package identity mismatch");
      pkg.files = await inventory(scan.stagedPath, budget);
      if (pkg.files.has("npm-shrinkwrap.json")) throw new Error("Package-local shrinkwrap is not supported by enforced install");
      const bin = typeof packageManifest.bin === "string" ? { [pkg.name.split("/").at(-1)]: packageManifest.bin } : packageManifest.bin;
      // npm versions disagree on escaping absolute file specs containing URL
      // punctuation. Give npm only generated, stage-relative names; integrity
      // still pins the copied bytes to the exact archive approved above.
      const archiveName = `${verified.sha256}.tgz`;
      await fs.copyFile(archive, path.join(archiveStage, archiveName));
      rewritten.packages[pkg.location] = { ...pkg.entry, bin, resolved: `file:.pkgxray-archives/${archiveName}`,
        integrity: `sha256-${Buffer.from(verified.sha256, "hex").toString("base64")}` };
      approvals.push({ path: pkg.location, ...a });
    }
    await fs.writeFile(path.join(stage, "package.json"), manifestBytes);
    await fs.writeFile(path.join(stage, "package-lock.json"), JSON.stringify(rewritten));
    const home = path.join(npmRoot, "home");
    await fs.mkdir(home);
    const userconfig = path.join(home, "user.npmrc");
    const globalconfig = path.join(home, "global.npmrc");
    await fs.writeFile(userconfig, "");
    await fs.writeFile(globalconfig, "");
    // Authenticate npm's real CLI before running it through the trusted Node.
    // This supports split Node/npm layouts without executing PATH shims.
    const npmCli = await resolveTrustedNpmCli(project, { explicit: deps.npmCli });
    await (deps.run || runCapture)(process.execPath, [npmCli, "ci", "--offline", "--ignore-scripts", "--no-audit", "--no-fund", "--no-update-notifier",
      "--include=dev", "--include=optional", "--include=peer", "--registry=http://127.0.0.1:9",
      `--cache=${path.join(npmRoot, "cache")}`, `--userconfig=${userconfig}`, `--globalconfig=${globalconfig}`],
    { timeoutMs: 300000, maxBytes: 4 * 1024 * 1024, spawnOptions: { cwd: stage, env: installEnvironment(home) } });
    await fs.mkdir(path.join(stage, "node_modules"), { recursive: true });
    // Check before removing metadata so a replaced root cannot redirect deletion.
    const modules = await fs.lstat(path.join(stage, "node_modules"));
    if (!modules.isDirectory() || modules.isSymbolicLink()) throw new Error("Installed node_modules must be a real directory");
    // The hidden npm lock has temporary URLs and is not approved package data.
    await fs.rm(path.join(stage, "node_modules/.package-lock.json"), { force: true });
    await verifyInstalled(stage, packages);
    // Copy only the verified tree back onto the project filesystem, preserving
    // links for a second verification before promotion. The OS temporary
    // directory may be on another filesystem.
    const promotionStage = path.join(workspace, "project");
    await fs.mkdir(promotionStage);
    await fs.cp(path.join(stage, "node_modules"), path.join(promotionStage, "node_modules"), { recursive: true, dereference: false, verbatimSymlinks: true });
    const checked = await verifyInstalled(promotionStage, packages);
    if (!(await readRegular(path.join(project, "package.json"))).equals(manifestBytes) ||
        !(await readRegular(path.join(project, "package-lock.json"))).equals(lockBytes)) throw new Error("Project manifest or lockfile changed during installation");
    if (artifact.fingerprint(cfg.loadConfig({ cwd: project }).config) !== initialFilePolicy) throw new Error("Project policy changed during installation");
    // A trusted caller may revalidate independently managed trust/policy and
    // durable audit availability immediately before promotion.
    await deps.beforePromote?.();
    const receipt = { schemaVersion: 1, command: "install", manifestSha256: hash(manifestBytes), lockfileSha256: hash(lockBytes),
      scannerBuildId: artifact.BUILD_ID, policySha256: artifact.fingerprint(config), lifecycleScripts: "disabled", acquisition: "approved-local-archives",
      ...checked, approvals, installedAt: new Date().toISOString() };
    await fs.writeFile(path.join(promotionStage, "node_modules/.pkgxray-install.json"), JSON.stringify(receipt, null, 2), { mode: 0o600 });
    const target = path.join(project, "node_modules");
    let backupPath = null;
    try {
      const stat = await fs.lstat(target);
      if (!stat.isDirectory() || stat.isSymbolicLink()) throw new Error("Existing node_modules must be a real directory");
      backupPath = path.join(project, `.pkgxray-previous-node_modules-${crypto.randomUUID()}`);
      await fs.rename(target, backupPath);
    } catch (error) { if (error.code !== "ENOENT") throw error; }
    try { await fs.rename(path.join(promotionStage, "node_modules"), target); }
    catch (error) { if (backupPath) await fs.rename(backupPath, target); throw error; }
    result = { decision: "allow", installed: checked.installed.length, skipped: checked.skipped, project,
      receiptPath: path.join(target, ".pkgxray-install.json"), backupPath, lifecycleScripts: "disabled" };
  } catch (error) {
    const failures = await cleanup();
    throw failures.length ? retainCleanupErrors(error, failures) : error;
  }
  const failures = await cleanup();
  if (failures.length) {
    result.cleanupIncomplete = { ...summarizeCleanupFailures(failures), lockPath: mutex };
  }
  return result;
}

module.exports = { installProject, validateLock, installEnvironment, verifyInstalled, resolveTrustedNpmCli,
  cleanupFailureSummary, installationErrorMessage };
