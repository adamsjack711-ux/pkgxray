"use strict";

// One explicit root Action archive. No resolver, tag fallback, target execution,
// publisher authentication or consumer-workspace interpretation.
const fs = require("node:fs/promises");
const { constants } = require("node:fs");
const path = require("node:path");
const os = require("node:os");
const crypto = require("node:crypto");
const { createUpstreamPolicy } = require("./network-policy");
const { runCapture } = require("./bounded-process");
const quarantine = require("./quarantine");
const { scanGithubActions, DEFAULT_LIMITS } = require("./actions-scan");
const LIMITS = Object.freeze({ maxArchiveBytes: 8 * 1024 * 1024, maxExpandedBytes: 32 * 1024 * 1024, maxEntries: 2000, artifactTimeoutMs: 15000, timeoutMs: 30000 });
function stop(reason) { const error = new Error(`ACTIONS_ARTIFACT_${reason}`); error.code = error.message; throw error; }
function remaining(deadline, signal) { signal.throwIfAborted(); const n = deadline - Date.now(); if (n <= 0) stop("TIMEOUT"); return n; }
function segment(value) { return value.length > 0 && value.length <= 255 && /^[A-Za-z0-9._@-]+$/.test(value) && ![".", ".."].includes(value) && !value.endsWith(".") && value.toLowerCase() !== ".git" && !/^(?:con|prn|aux|nul|com[0-9]|lpt[0-9])(?:\.|$)/i.test(value); }
function member(value) {
  if (typeof value !== "string" || value.length > 4096 || !value) stop("ARCHIVE_LAYOUT");
  const name = value.endsWith("/") ? value.slice(0, -1) : value;
  if (name.split("/").length > 33 || !name.split("/").every(segment)) stop("ARCHIVE_LAYOUT");
  return name;
}
function record(value, allowed) {
  if (!value || typeof value !== "object" || ![Object.prototype, null].includes(Object.getPrototypeOf(value)) || Reflect.ownKeys(value).some(key => typeof key !== "string" || !allowed.has(key) || !Object.hasOwn(Object.getOwnPropertyDescriptor(value, key), "value"))) stop("INPUT");
}
function settings(input, options, testTransport) {
  record(input, new Set(["owner", "repository", "revision", "expectedArchiveSHA256", "gitObjectProof", "actionSubdirectory"]));
  if (!input || typeof input !== "object" || Array.isArray(input) || Object.keys(input).some(key => !["owner", "repository", "revision", "expectedArchiveSHA256", "gitObjectProof", "actionSubdirectory"].includes(key))) stop("INPUT");
  if (typeof input.owner !== "string" || !/^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/.test(input.owner || "") || typeof input.repository !== "string" || input.repository.length > 100 || !/^[A-Za-z0-9._-]+$/.test(input.repository) || !segment(input.repository) || /\.git$/i.test(input.repository) ||
      typeof input.revision !== "string" || !/^[a-f0-9]{40}$/.test(input.revision) || typeof input.expectedArchiveSHA256 !== "string" || !/^[a-f0-9]{64}$/.test(input.expectedArchiveSHA256) ||
      !input.gitObjectProof || typeof input.gitObjectProof !== "object" || (input.actionSubdirectory !== undefined && input.actionSubdirectory !== "")) stop("INPUT");
  const allowed = new Set([...Object.keys(LIMITS), ...Object.keys(DEFAULT_LIMITS), "signal", "inspectLargeEntrypoints", "inspectLargeInputFlows", "largeEntrypointOptions", "jevReview", "jevOptions"]);
  record(options, allowed);
  if (!options || typeof options !== "object" || Array.isArray(options) || Object.keys(options).some(key => !allowed.has(key)) || (testTransport !== undefined && typeof testTransport !== "function") || ![undefined, "preview"].includes(options.jevReview)) stop("INPUT");
  const limits = { ...LIMITS }, scan = {};
  for (const [key, cap] of Object.entries({ ...LIMITS, ...DEFAULT_LIMITS })) if (options[key] !== undefined) {
    if (!Number.isSafeInteger(options[key]) || options[key] < 1 || options[key] > cap) stop("INPUT");
    if (Object.hasOwn(LIMITS, key)) limits[key] = options[key]; else scan[key] = options[key];
  }
  if (options.inspectLargeInputFlows !== undefined && typeof options.inspectLargeInputFlows !== "boolean") stop("INPUT");
  scan.inspectLargeInputFlows=options.inspectLargeInputFlows;
  if (options.inspectLargeEntrypoints !== undefined && typeof options.inspectLargeEntrypoints !== "boolean") stop("INPUT");
  if (options.largeEntrypointOptions !== undefined && options.inspectLargeEntrypoints !== true) stop("INPUT");
  if (options.largeEntrypointOptions !== undefined) record(options.largeEntrypointOptions, new Set(Object.keys(require("./actions-large-entrypoints").LARGE_LIMITS)));
  if (options.inspectLargeEntrypoints) scan.largeEntrypointOptions = require("./actions-large-entrypoints").largeOptions(options.largeEntrypointOptions);
  if (options.signal !== undefined && !(options.signal instanceof AbortSignal)) stop("INPUT");
  return { limits, scan };
}
async function digest(file, cap, deadline, signal) {
  if (await fs.realpath(file) !== file) stop("IDENTITY_CHANGED");
  const handle = await fs.open(file, constants.O_RDONLY | (constants.O_NOFOLLOW || 0) | (constants.O_NONBLOCK || 0));
  try {
    const before = await handle.stat(), named = await fs.lstat(file);
    if (!before.isFile() || before.nlink !== 1 || (before.mode & 0o077) !== 0 || before.size > cap || named.dev !== before.dev || named.ino !== before.ino) stop("IDENTITY_CHANGED");
    const hash = crypto.createHash("sha256"), buffer = Buffer.alloc(65536); let bytes = 0;
    while (true) { remaining(deadline, signal); const read = await handle.read(buffer, 0, Math.min(buffer.length, cap + 1 - bytes), bytes); if (!read.bytesRead) break; bytes += read.bytesRead; if (bytes > cap) stop("ARCHIVE_LAYOUT"); hash.update(buffer.subarray(0, read.bytesRead)); }
    const after = await handle.stat(), current = await fs.lstat(file);
    if (await fs.realpath(file) !== file || !current.isFile() || current.nlink !== 1 || current.dev !== before.dev || current.ino !== before.ino || bytes !== before.size || after.size !== before.size || after.mtimeMs !== before.mtimeMs || after.ctimeMs !== before.ctimeMs || current.size !== after.size || current.mtimeMs !== after.mtimeMs || current.ctimeMs !== after.ctimeMs) stop("IDENTITY_CHANGED");
    return { sha256: hash.digest("hex"), bytes, dev: before.dev, ino: before.ino, mtimeMs: before.mtimeMs, ctimeMs: before.ctimeMs };
  } finally { await handle.close(); }
}
function listingInventory(listing, prefix, limits) {
  const lines = quarantine.splitTarListing(listing); quarantine.validateTarListing(lines, limits.maxExpandedBytes, limits.maxEntries);
  const explicit = new Map(), folded = new Set(), expected = new Map();
  for (const line of lines) {
    if (/[\s\x00-\x1f\x7f]$/.test(line)) stop("ARCHIVE_LAYOUT");
    const entry = quarantine.parseTarListingLine(line), name = member(entry.path);
    if (name !== prefix && !name.startsWith(prefix + "/")) stop("ARCHIVE_LAYOUT");
    if (folded.has(name.toLowerCase())) stop("ARCHIVE_LAYOUT"); folded.add(name.toLowerCase());
    if (!Number.isSafeInteger(entry.size) || (entry.typeChar === "d" && entry.size !== 0)) stop("ARCHIVE_LAYOUT");
    const relative = name === prefix ? "" : name.slice(prefix.length + 1);
    if (!relative && entry.typeChar !== "d") stop("ARCHIVE_LAYOUT");
    explicit.set(relative, { directory: entry.typeChar === "d", bytes: entry.size });
  }
  for (const [file, info] of explicit) {
    const parts = file ? file.split("/") : []; let parent = "";
    for (let n = 0; n < parts.length - 1; n++) {
      parent += (parent ? "/" : "") + parts[n];
      if (explicit.has(parent) && !explicit.get(parent).directory) stop("ARCHIVE_LAYOUT");
      expected.set(parent, { directory: true, bytes: 0 });
    }
    if (file) expected.set(file, info);
  }
  // Case aliases between implicit and explicit directories must also abstain.
  const aliases = new Set(); for (const file of expected.keys()) { if (aliases.has(file.toLowerCase())) stop("ARCHIVE_LAYOUT"); aliases.add(file.toLowerCase()); }
  if (expected.size > limits.maxEntries) stop("ARCHIVE_LAYOUT");
  const metadata = ["action.yml", "action.yaml"].filter(file => expected.has(file));
  if (metadata.length !== 1 || expected.get(metadata[0]).directory) stop("ARCHIVE_LAYOUT");
  return expected;
}
async function auditTree(root, expected, limits, deadline, signal) {
  const pending = [""]; let entries = 0, bytes = 0;
  for (let cursor = 0; cursor < pending.length; cursor++) {
    remaining(deadline, signal); const relative = pending[cursor], directory = path.join(root, relative);
    const directoryStat = await fs.lstat(directory);
    if (!directoryStat.isDirectory() || await fs.realpath(directory) !== directory) stop("IDENTITY_CHANGED");
    const listing = await fs.opendir(directory);
    try { for await (const item of listing) {
      remaining(deadline, signal); if (++entries > limits.maxEntries) stop("ARCHIVE_LAYOUT");
      const file = relative ? `${relative}/${item.name}` : item.name, info = expected.get(file), absolute = path.join(root, file);
      if (!info || !segment(item.name)) stop("ARCHIVE_LAYOUT");
      const stat = await fs.lstat(absolute);
      if (await fs.realpath(absolute) !== absolute || (info.directory ? !stat.isDirectory() : !stat.isFile() || stat.nlink !== 1 || stat.size !== info.bytes)) stop("IDENTITY_CHANGED");
      if (info.directory) pending.push(file); else if ((bytes += stat.size) > limits.maxExpandedBytes) stop("ARCHIVE_LAYOUT");
    } } finally { await listing.close().catch(() => {}); }
  }
  if (entries !== expected.size) stop("ARCHIVE_LAYOUT");
  return { entries, bytes };
}
async function scanPinnedGithubAction(input, options = {}, testTransport) {
  let phase = "INPUT", workspace, timer, artifactTimer, abort, callerSignal;
  const controller = new AbortController(), started = Date.now();
  try {
    const { limits, scan } = settings(input, options, testTransport);
    input = { ...input }; options = { ...options }; callerSignal = options.signal; // Snapshot operator pins/options before asynchronous work.
    if (options.jevOptions !== undefined) { record(options.jevOptions, new Set(Reflect.ownKeys(options.jevOptions))); options.jevOptions = { ...options.jevOptions }; }
    if (process.platform === "win32") stop("INPUT"); // Initial trusted-tool scope is POSIX.
    callerSignal?.throwIfAborted();
    abort = () => controller.abort(callerSignal.reason); callerSignal?.addEventListener("abort", abort, { once: true });
    const deadline = started + Math.min(limits.artifactTimeoutMs, limits.timeoutMs), signal = controller.signal;
    timer = setTimeout(() => controller.abort(new Error("deadline")), Math.max(1, started + limits.timeoutMs - Date.now()));
    artifactTimer = setTimeout(() => controller.abort(new Error("deadline")), Math.max(1, deadline - Date.now()));
    remaining(deadline, signal); phase = "PROOF";
    input.gitObjectProof = require("./git-object-proof").prepareGitObjectProof({ expectedRevision: input.revision, proof: input.gitObjectProof }).proof;
    remaining(deadline, signal); phase = "INPUT";
    const url = `https://codeload.github.com/${input.owner}/${input.repository}/tar.gz/${input.revision}`;
    const policy = createUpstreamPolicy("https://codeload.github.com");
    const validate = value => { if (String(value) !== url) stop("DOWNLOAD"); return policy(value); };
    validate(url); phase = "DOWNLOAD";
    workspace = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), "pkgxray-action-artifact-"))); await fs.chmod(workspace, 0o700);
    const archive = path.join(workspace, "archive.tar.gz"), root = path.join(workspace, "source");
    const downloadOptions = { validate, maxBytes: limits.maxArchiveBytes, maxRedirects: 0, timeoutMs: remaining(deadline, signal), signal };
    await (testTransport || require("./http-client").downloadFile)(url, archive, downloadOptions);
    phase = "ARCHIVE_HASH"; const before = await digest(archive, limits.maxArchiveBytes, deadline, signal);
    if (before.sha256 !== input.expectedArchiveSHA256) stop("ARCHIVE_HASH");
    phase = "ARCHIVE_LAYOUT";
    const capture = args => runCapture("tar", args, { timeoutMs: remaining(deadline, signal), maxLines: limits.maxEntries, maxBytes: 1024 * 1024, spawnOptions: { signal } });
    const expected = listingInventory(await capture(["-tvzf", archive]), `${input.repository}-${input.revision}`, limits);
    phase = "EXTRACTION"; await fs.mkdir(root, { mode: 0o700 });
    await capture(["-xzf", archive, "-C", root, "--strip-components", "1", "--no-same-owner", "--no-same-permissions"]);
    await quarantine.normalizeTreePermissions(root, { timeoutMs: remaining(deadline, signal), signal });
    const inventory = await auditTree(root, expected, limits, deadline, signal);
    const after = await digest(archive, limits.maxArchiveBytes, deadline, signal);
    if (after.sha256 !== before.sha256 || after.dev !== before.dev || after.ino !== before.ino || after.bytes !== before.bytes || after.mtimeMs !== before.mtimeMs || after.ctimeMs !== before.ctimeMs) stop("IDENTITY_CHANGED");
    clearTimeout(artifactTimer); remaining(deadline, signal); phase = "PROOF";
    const result = await scanGithubActions(root, { ...scan, sourceContext: "action-repository", expectedRootPath: root,
      expectedGitRevision: input.revision, gitObjectProof: input.gitObjectProof, signal, inspectLargeEntrypoints: options.inspectLargeEntrypoints,
      ...(options.jevReview === "preview" ? { jevReview: "preview", jevOptions: { ...options.jevOptions, apiKey: typeof options.jevOptions?.apiKey === "string" ? options.jevOptions.apiKey : "" } } : {}) });
    remaining(started + limits.timeoutMs, signal);
    result.installationApproval = false; result.assessment.installationAuthorized = false;
    result.sourceCoverage.pinnedActionArtifact = publicPinnedActionArtifact({ requested: true, archiveSHA256Verified: true, archiveSHA256: before.sha256, archiveBytes: before.bytes,
      archiveEntries: inventory.entries, expandedBytes: inventory.bytes, rootActionSelected: true });
    return result;
  } catch (cause) {
    if (typeof cause?.code === "string" && cause.code.startsWith("ACTIONS_ARTIFACT_")) throw cause;
    const reason = callerSignal?.aborted ? "ABORTED" : controller.signal.aborted ? "TIMEOUT" : phase;
    const error = new Error(`ACTIONS_ARTIFACT_${reason}`); error.code = error.message;
    if (typeof cause?.code === "string" && cause.code.startsWith("GIT_PROOF_")) error.proofCode = cause.code;
    throw error;
  } finally {
    clearTimeout(timer); clearTimeout(artifactTimer); if (abort && callerSignal) callerSignal.removeEventListener("abort", abort);
    if (workspace) { try { await fs.rm(workspace, { recursive: true, force: true }); } catch { stop("CLEANUP"); } }
  }
}
function publicPinnedActionArtifact(value) {
  if (!value || typeof value !== "object" || Array.isArray(value)) return undefined;
  const count = (n, cap) => Number.isSafeInteger(n) && n >= 0 && n <= cap ? n : null;
  const archiveSHA256 = typeof value.archiveSHA256 === "string" && /^[a-f0-9]{64}$/.test(value.archiveSHA256) ? value.archiveSHA256 : null;
  const archiveBytes = count(value.archiveBytes, LIMITS.maxArchiveBytes), archiveEntries = count(value.archiveEntries, LIMITS.maxEntries), expandedBytes = count(value.expandedBytes, LIMITS.maxExpandedBytes);
  const verified = value.requested === true && value.archiveSHA256Verified === true && archiveSHA256 !== null && archiveBytes > 0 && archiveEntries > 0 && expandedBytes !== null;
  return { requested: value.requested === true, archiveSHA256Verified: verified, archiveSHA256, archiveBytes, archiveEntries, expandedBytes,
    rootActionSelected: verified && value.rootActionSelected === true, repositoryVerified: false, publisherAuthenticated: false, wholeRepositoryVerified: false };
}
module.exports = { scanPinnedGithubAction, publicPinnedActionArtifact, LIMITS };
