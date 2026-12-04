"use strict";

const fs = require("node:fs/promises");
const path = require("node:path");
const crypto = require("node:crypto");
const { pathToFileURL } = require("node:url");
const artifact = require("./artifact");
const cfg = require("./config");
const npmRange = require("./npm-range");
const { guardExtension } = require("./quarantine");
const { runCapture } = require("./bounded-process");

const NAME = /^(?:@[a-zA-Z0-9][a-zA-Z0-9._-]*\/)?[a-zA-Z0-9][a-zA-Z0-9._-]*$/;
const VERSION = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
const hash = bytes => crypto.createHash("sha256").update(bytes).digest("hex");
const object = value => value && typeof value === "object" && !Array.isArray(value);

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

async function verifyInstalled(root, packages, { requireCompleteTree = false } = {}) {
  root = await fs.realpath(root);
  const expected = new Map();
  const expectedArtifacts = new Map();
  const manifestPaths = new Set();
  const manifestBytes = new Map();
  const namespaces = new Set();
  // Consume package identity tuples, rather than matching node_modules text
  // inside a scope or mistaking a package basename for a container.
  function binNamespace(location) {
    const parts = location.split("/");
    let index = 0, namespace;
    while (index < parts.length) {
      if (parts[index] !== "node_modules") throw new Error("Invalid installed package location");
      namespace = `${parts.slice(0, ++index).join("/")}/.bin`;
      const name = parts[index]?.startsWith("@") ? parts.slice(index, index + 2).join("/") : parts[index];
      if (typeof name !== "string" || !NAME.test(name)) throw new Error("Invalid installed package location");
      index += name.startsWith("@") ? 2 : 1;
    }
    return namespace;
  }
  const presentPackages = [];
  const installed = [];
  const skipped = [];
  for (const pkg of packages) {
    try { await fs.lstat(path.join(root, pkg.location)); }
    catch (error) {
      // Bundle selections require every selected optional as well as required node.
      if (error.code === "ENOENT" && requireCompleteTree) {
        const incomplete = new Error(`Selected package missing after install: ${pkg.location}`);
        incomplete.reason = "INSTALL_TREE_INCOMPLETE";
        if (pkg.artifactSha256) incomplete.artifactDigest = pkg.artifactSha256;
        throw incomplete;
      }
      if (error.code === "ENOENT" && pkg.entry.optional === true) { skipped.push(pkg.location); continue; }
      throw error;
    }
    installed.push(pkg.location);
    presentPackages.push(pkg);
    namespaces.add(binNamespace(pkg.location));
    if (pkg.files.has("package.json")) manifestPaths.add(`${pkg.location}/package.json`);
    for (const [rel, digest] of pkg.files) {
      const file = `${pkg.location}/${rel}`;
      expected.set(file, digest);
      expectedArtifacts.set(file, pkg.artifactSha256);
    }
  }
  const seen = new Set();
  const executableEntries = [];
  async function walk(rel) {
    for (const entry of await fs.readdir(path.join(root, rel), { withFileTypes: true })) {
      const file = `${rel}/${entry.name}`;
      const full = path.join(root, file);
      if (namespaces.has(rel) || entry.isSymbolicLink()) {
        // Do not follow executable links (or a forged executable directory).
        executableEntries.push({ file, full, link: entry.isSymbolicLink() ? await fs.readlink(full) : null });
      } else if (entry.isDirectory()) await walk(file);
      else if (entry.isFile()) {
        if (file === "node_modules/.package-lock.json") continue;
        if (!expected.has(file)) throw new Error(`Unapproved installed bytes: ${file}`);
        const bytes = await fs.readFile(full);
        if (hash(bytes) !== expected.get(file)) throw new Error(`Unapproved installed bytes: ${file}`);
        if (manifestPaths.has(file)) manifestBytes.set(file, bytes);
        seen.add(file);
      } else throw new Error(`Unsupported installed entry: ${file}`);
    }
  }
  await walk("node_modules");
  // Preserve missing-file attribution before evaluating executable declarations.
  for (const file of expected.keys()) if (!seen.has(file)) {
    const incomplete = new Error(`Approved file missing after install: ${file}`);
    if (requireCompleteTree) {
      incomplete.reason = "INSTALL_TREE_INCOMPLETE";
      const digest = expectedArtifacts.get(file);
      if (typeof digest === "string" && /^[a-f0-9]{64}$/.test(digest)) incomplete.artifactDigest = digest;
    }
    throw incomplete;
  }
  function binFailure(reason, digest) {
    const error = new Error(reason);
    error.reason = reason;
    if (typeof digest === "string" && /^[a-f0-9]{64}$/.test(digest)) error.artifactDigest = digest;
    return error;
  }
  const commands = new Map();
  for (const pkg of presentPackages) {
    const bytes = manifestBytes.get(`${pkg.location}/package.json`);
    // Small callers may supply only a byte inventory. Such an inventory cannot
    // authorize executable declarations from an unbound lockfile bin field.
    if (!bytes) {
      if (pkg.entry.bin !== undefined) throw binFailure("INSTALL_BIN_METADATA_INVALID", pkg.artifactSha256);
      continue;
    }
    let manifest;
    try {
      manifest = JSON.parse(bytes);
      if (!object(manifest)) throw new Error("manifest");
      validateBin(manifest);
    } catch { throw binFailure("INSTALL_BIN_METADATA_INVALID", pkg.artifactSha256); }
    const name = typeof manifest.name === "string" ? manifest.name.split("/").at(-1) : null;
    const bins = typeof manifest.bin === "string" ? { [name]: manifest.bin } : manifest.bin || {};
    if (typeof manifest.bin === "string" && (!name || !/^[a-zA-Z0-9][a-zA-Z0-9._-]*$/.test(name))) {
      throw binFailure("INSTALL_BIN_METADATA_INVALID", pkg.artifactSha256);
    }
    const namespace = binNamespace(pkg.location);
    for (const [command, target] of Object.entries(bins)) {
      const file = `${pkg.location}/${path.posix.normalize(target)}`;
      if (!expected.has(file)) throw binFailure("INSTALL_BIN_TARGET_MISSING", pkg.artifactSha256);
      const link = `${namespace}/${command}`;
      if (!commands.has(link)) commands.set(link, { targets: new Set(), digests: new Set() });
      // npm can choose one provider when legitimate declarations collide in a
      // namespace. Every permissible winner must declare this exact command.
      commands.get(link).targets.add(file);
      commands.get(link).digests.add(pkg.artifactSha256);
    }
  }
  const linked = new Set();
  for (const entry of executableEntries) {
    const command = commands.get(entry.file);
    const target = entry.link === null ? null : path.relative(root, path.resolve(path.dirname(entry.full), entry.link)).split(path.sep).join("/");
    if (!command || entry.link === null || path.isAbsolute(entry.link) || entry.link.includes("\\") || !command.targets.has(target)) {
      throw binFailure("INSTALL_BIN_MISMATCH", expectedArtifacts.get(target));
    }
    let resolved;
    try { resolved = path.relative(root, await fs.realpath(entry.full)).split(path.sep).join("/"); }
    catch { throw binFailure("INSTALL_BIN_MISMATCH", expectedArtifacts.get(target)); }
    if (resolved !== target) throw binFailure("INSTALL_BIN_MISMATCH", expectedArtifacts.get(target));
    linked.add(entry.file);
  }
  for (const [file, command] of commands) if (!linked.has(file)) {
    throw binFailure("INSTALL_BIN_MISSING", command.digests.size === 1 ? [...command.digests][0] : null);
  }
  return { installed, skipped };
}

async function installProject(project = ".", options = {}, deps = {}) {
  if (options.dependencyModel === require('./npm-composition').MODEL) {
    await compositionInputs(project, options);
    const error = new Error('WORKSPACE_INSTALL_NOT_READY'); error.reason = 'WORKSPACE_INSTALL_NOT_READY'; throw error;
  }
  if (process.platform === "win32") throw new Error("Enforced install currently supports POSIX npm installations only");
  project = await fs.realpath(path.resolve(project));
  const mutex = path.join(project, ".pkgxray-install.lock");
  await fs.mkdir(mutex, { mode: 0o700 }); // Exclusive; concurrent installs must fail.
  let workspace;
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
    const stage = path.join(workspace, "project");
    await fs.mkdir(stage);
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
      pkg.artifactSha256 = verified.sha256;
      compressedBytes += verified.size;
      if (compressedBytes > 512 * 1024 * 1024) throw new Error("Install archive-byte budget exceeded");
      const packageManifest = JSON.parse(await readRegular(path.join(scan.stagedPath, "package.json")));
      // Package-local dependency metadata can trigger resolution too.
      validateSpecs({ ...packageManifest, devDependencies: undefined });
      if (packageManifest.name !== pkg.name || packageManifest.version !== pkg.version) throw new Error("Approved package identity mismatch");
      pkg.files = await inventory(scan.stagedPath, budget);
      if (pkg.files.has("npm-shrinkwrap.json")) throw new Error("Package-local shrinkwrap is not supported by enforced install");
      const bin = typeof packageManifest.bin === "string" ? { [pkg.name.split("/").at(-1)]: packageManifest.bin } : packageManifest.bin;
      rewritten.packages[pkg.location] = { ...pkg.entry, bin, resolved: pathToFileURL(archive).href,
        integrity: `sha256-${Buffer.from(verified.sha256, "hex").toString("base64")}` };
      approvals.push({ path: pkg.location, ...a });
    }
    await fs.writeFile(path.join(stage, "package.json"), manifestBytes);
    await fs.writeFile(path.join(stage, "package-lock.json"), JSON.stringify(rewritten));
    const home = path.join(workspace, "home");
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
      `--cache=${path.join(workspace, "cache")}`, `--userconfig=${userconfig}`, `--globalconfig=${globalconfig}`],
    { timeoutMs: 300000, maxBytes: 4 * 1024 * 1024, spawnOptions: { cwd: stage, env: installEnvironment(home) } });
    await fs.mkdir(path.join(stage, "node_modules"), { recursive: true });
    // This tightening is supplied by the trusted bundle caller, never project
    // config or npm flags. The ordinary installer retains optional semantics.
    async function verifyPromotionInputs() {
      const checked = await verifyInstalled(stage, packages, { requireCompleteTree: deps.requireCompleteTree === true });
      if (!(await readRegular(path.join(project, "package.json"))).equals(manifestBytes) ||
          !(await readRegular(path.join(project, "package-lock.json"))).equals(lockBytes)) throw new Error("Project manifest or lockfile changed during installation");
      if (artifact.fingerprint(cfg.loadConfig({ cwd: project }).config) !== initialFilePolicy) throw new Error("Project policy changed during installation");
      return checked;
    }
    let checked = await verifyPromotionInputs();
    // A trusted caller may revalidate independently managed trust/policy and
    // durable audit availability immediately before promotion.
    const beforePromote = deps.beforePromote;
    if (beforePromote != null) {
      await Reflect.apply(beforePromote, deps, []);
      checked = await verifyPromotionInputs();
    }
    // npm's hidden lock contains temporary file URLs that will no longer exist.
    await fs.rm(path.join(stage, "node_modules/.package-lock.json"), { force: true });
    const receipt = { schemaVersion: 1, command: "install", manifestSha256: hash(manifestBytes), lockfileSha256: hash(lockBytes),
      scannerBuildId: artifact.BUILD_ID, policySha256: artifact.fingerprint(config), lifecycleScripts: "disabled", acquisition: "approved-local-archives",
      ...checked, approvals, installedAt: new Date().toISOString() };
    await fs.writeFile(path.join(stage, "node_modules/.pkgxray-install.json"), JSON.stringify(receipt, null, 2), { mode: 0o600 });
    const target = path.join(project, "node_modules");
    let backupPath = null;
    try {
      const stat = await fs.lstat(target);
      if (!stat.isDirectory() || stat.isSymbolicLink()) throw new Error("Existing node_modules must be a real directory");
      backupPath = path.join(project, `.pkgxray-previous-node_modules-${crypto.randomUUID()}`);
      await fs.rename(target, backupPath);
    } catch (error) { if (error.code !== "ENOENT") throw error; }
    try { await fs.rename(path.join(stage, "node_modules"), target); }
    catch (error) { if (backupPath) await fs.rename(backupPath, target); throw error; }
    return { decision: "allow", installed: checked.installed.length, skipped: checked.skipped, project,
      receiptPath: path.join(target, ".pkgxray-install.json"), backupPath, lifecycleScripts: "disabled" };
  } finally {
    if (workspace) await fs.rm(workspace, { recursive: true, force: true });
    await fs.rmdir(mutex);
  }
}

const compositionInputs = (project, policy) => require('./npm-composition').loadProject(project, policy);

const stageCompositionInputs = (...args) => require("./npm-composition-stage").stageInputs(...args);
const verifyCompositionTree = (...args) => require("./npm-composition-stage").verifyTree(...args);

module.exports = { inventory, stageCompositionInputs, verifyCompositionTree, compositionInputs, installProject, validateLock, installEnvironment, verifyInstalled, resolveTrustedNpmCli };
