#!/usr/bin/env node
"use strict";

// Fixed public controls: registry metadata and archives are data, never programs.
const fs = require("node:fs/promises");
const os = require("node:os");
const path = require("node:path");
const crypto = require("node:crypto");
const { execFileSync } = require("node:child_process");
const { BUILD_ID } = require("../src/artifact");
const { requestText } = require("../src/http-client");
const { publicCargoBuildReferences } = require("../src/cargo-source-references");
const { createCapture, openReplay, archiveUrl, ARCHIVE_LIMIT, ORIGINAL_ARCHIVE_PINS } = require("./cargo-private-capture");
const { createUpstreamPolicy } = require("../src/cache-upstream-policy");
const CONTROLS = Object.freeze([
  ["itoa", "1.0.14", "it/oa/itoa"], ["ryu", "1.0.19", "3/r/ryu"],
  ["memchr", "2.7.4", "me/mc/memchr"], ["unicode-ident", "1.0.16", "un/ic/unicode-ident"],
  ["cfg-if", "1.0.0", "cf/g-/cfg-if"]
].map(([name, version, indexPath]) => Object.freeze({ name, version, indexUrl: `https://index.crates.io/${indexPath}` })));
const sha = value => crypto.createHash("sha256").update(value).digest("hex");
const ROOT = path.resolve(__dirname, "..");

function indexPin(pin, body) {
  const records = body.split("\n").filter(Boolean).map(line => JSON.parse(line));
  const matches = records.filter(row => row.name === pin.name && row.vers === pin.version);
  if (matches.length !== 1 || !/^[a-f0-9]{64}$/.test(matches[0].cksum)) throw new Error("Invalid exact registry pin");
  return { ...pin, indexBodySha256: sha(body), indexRecordSha256: sha(JSON.stringify(matches[0])),
    expectedArchiveSha256: matches[0].cksum, yankedAtObservation: matches[0].yanked === true };
}
async function getIndex(pin) {
  const target = createUpstreamPolicy("https://index.crates.io")(pin.indexUrl);
  const response = await requestText(target.url, { lookup: target.lookup, timeoutMs: 15000, maxBytes: 2 * 1024 * 1024,
    headers: { "user-agent": "pkgxray public static validation" } });
  if (response.statusCode !== 200) throw new Error("Registry index unavailable");
  return response.body;
}
function projection(result) {
  if (!["review", "block"].includes(result.decision) || result.installationApproval !== false) throw new Error("Unexpected scan authority");
  const artifacts = result.artifacts || [];
  return { decision: result.decision, installationApproval: false,
    artifactCoverage: coverageProjection(result.artifactCoverage),
    artifacts: artifacts.map(row => ({ name: row.name, version: row.version, status: row.status,
      checksumStatus: row.checksumStatus, sourceStatus: row.sourceStatus, identityStatus: row.identityStatus || null,
      expectedSha256: row.expectedSha256 || null, sha256: row.sha256 || null, archiveBytes: row.archiveBytes || null,
      sourceCoverage: coverageProjection(row.sourceCoverage), publisherAuthenticated: false })),
    findings: (result.report?.findings || []).reduce((counts, row) => {
      const key = `${row.severity}:${row.category}`;
      if (/^(?:critical|high|medium|low|info):[a-z0-9-]{1,100}$/.test(key)) counts[key] = (counts[key] || 0) + 1;
      return counts;
    }, {}) };
}
function coverageProjection(value) {
  if (!value) return null;
  const cargoBuildReferences = publicCargoBuildReferences(value.cargoBuildReferences);
  const keys = ["requested", "complete", "candidates", "selected", "verified", "sourceFiles", "sourceBytes", "omitted",
    "goChecksumsVerified", "nativeBehaviorModeled", "scannedFiles", "scannedBytes", "skippedFiles", "inventoryEntries"];
  return { ...Object.fromEntries(keys.filter(key => typeof value[key] === "boolean" || Number.isSafeInteger(value[key])).map(key => [key, value[key]])),
    ...(cargoBuildReferences ? { cargoBuildReferences } : {}),
    reasonCount: value.reasons?.length || 0, reasonSha256: (value.reasons || []).map(reason => sha(String(reason))) };
}
async function runValidation(options = {}, trusted = {}) {
  if ((options.captureDir && options.runNetwork !== true) || (options.replayDir && (options.runNetwork || options.captureDir || !/^[a-f0-9]{64}$/.test(options.manifestSha256 || ""))) || (options.manifestSha256 && !options.replayDir)) throw new Error("Conflicting capture/replay options");
  let replay = null, capture = null;
  const report = { schemaVersion: 1, cohortId: "cargo-public-five-v1", cohortSha256: sha(JSON.stringify(CONTROLS)),
    mode: options.replayDir ? "offline-capture-replay" : options.captureDir ? "network-static-capture" : options.runNetwork === true ? "network-static-scan" : "offline-plan", recordedAt: new Date().toISOString(),
    selection: "Five exact-version established-package controls fixed before scanning; no replacement on failure.",
    labelPolicy: "Unlabelled controls, not independently certified benign; no recall, false-positive or safety estimate.",
    runnerSha256: sha(await fs.readFile(__filename)), scannerBuildId: BUILD_ID, node: process.version,
    targetCodeExecuted: false, installed: false, jevRequested: false, sourceContentReturned: false, rows: [] };
  report.sourceRevision = execFileSync("git", ["rev-parse", "HEAD"], { cwd: ROOT, encoding: "utf8" }).trim();
  report.worktreeDirtyAtStart = Boolean(execFileSync("git", ["status", "--porcelain"], { cwd: ROOT, encoding: "utf8" }).trim());
  if (options.captureDir || options.replayDir) {
    report.captureHelperSha256 = sha(await fs.readFile(path.join(__dirname, "cargo-private-capture.js")));
    report.originalArchivePinsSha256 = sha(JSON.stringify(trusted.fixtureArchivePins || ORIGINAL_ARCHIVE_PINS));
  }
  try {
    if (options.replayDir) replay = await openReplay(options.replayDir, CONTROLS, indexPin, options.manifestSha256, trusted.fixtureArchivePins);
    if (options.captureDir) capture = await createCapture(options.captureDir, CONTROLS, trusted.fixtureArchivePins);
  } catch {
    report.capture = { complete: false, manifestSha256: options.manifestSha256 || null };
    report.rows = CONTROLS.map(pin => ({ ...pin, status: "not-run", errorCategory: options.replayDir ? "capture-preflight-failed" : "capture-directory-unavailable" }));
    report.summary = { selected: CONTROLS.length, attempted: 0, scanned: 0, errors: CONTROLS.length, metrics: null };
    report.completedAt = new Date().toISOString();
    return report;
  }
  if (replay) report.capture = { complete: true, manifestSha256: replay.manifestSha256 };
  if (options.runNetwork !== true && !replay) {
    report.rows = CONTROLS.map(pin => ({ ...pin, status: "planned" }));
    report.summary = { selected: 5, attempted: 0, scanned: 0, errors: 0, metrics: null };
    return report;
  }
  const acquire = trusted.getIndex || getIndex;
  // Observe every selected index pin before starting any artifact scan.
  for (const pin of CONTROLS) {
    try {
      let pinned;
      if (replay) pinned = replay.pins.find(row => row.name === pin.name);
      else {
        const body = await acquire(pin);
        pinned = indexPin(pin, body);
        if (capture) await capture.index(pinned, body);
      }
      report.rows.push({ ...pinned, status: "pinned" });
    }
    catch { report.rows.push({ ...pin, status: "index-error", errorCategory: "exact-index-pin-unavailable" }); }
  }
  const scan = trusted.scan || require("../src/rust-go-scan").scanRustGo;
  for (const row of report.rows) {
    if (row.status !== "pinned") continue;
    let directory;
    try {
      directory = await fs.mkdtemp(path.join(os.tmpdir(), "pkgxray-cargo-public-"));
      await fs.chmod(directory, 0o700);
      const lock = `version = 3\n\n[[package]]\nname = "${row.name}"\nversion = "${row.version}"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "${row.expectedArchiveSha256}"\n`;
      row.lockSha256 = sha(lock);
      await fs.writeFile(path.join(directory, "Cargo.lock"), lock, { mode: 0o600 });
      let artifactOptions;
      if (replay) artifactOptions = { downloadFile: replay.downloadFile };
      else if (capture) artifactOptions = { downloadFile: async (url, destination, downloadOptions) => {
        if (String(url) !== archiveUrl(row)) throw new Error("Unexpected capture download");
        await (trusted.downloadFile || require("../src/http-client").downloadFile)(url, destination, downloadOptions);
        await capture.archive(row, destination);
      } };
      const result = projection(await scan(path.join(directory, "Cargo.lock"), {
        verifyArtifacts: true, vulnerabilityCheck: false, ...(artifactOptions ? { artifactOptions } : {}), signal: AbortSignal.timeout(20000)
      }));
      if (result.artifacts.length !== 1 || result.artifacts[0].name !== row.name || result.artifacts[0].version !== row.version ||
          result.artifacts[0].expectedSha256 !== row.expectedArchiveSha256) throw new Error("Artifact selection mismatch");
      const artifact = result.artifacts[0];
      if ((capture || replay) && artifact.checksumStatus === "verified" &&
          (artifact.sha256 !== row.expectedArchiveSha256 || !Number.isSafeInteger(artifact.archiveBytes) || artifact.archiveBytes < 1 || artifact.archiveBytes > ARCHIVE_LIMIT)) throw new Error("Invalid archive verification claim");
      row.status = "scanned"; row.result = result;
    } catch { row.status = "scan-error"; row.errorCategory = "artifact-scan-did-not-complete"; }
    finally { if (directory) await fs.rm(directory, { recursive: true, force: true }); }
    trusted.progress?.(row.name, row.status);
  }
  if (capture) {
    try { report.capture = await capture.finish(); }
    catch { report.capture = { complete: false, manifestSha256: null }; }
  }
  const scanned = report.rows.filter(row => row.status === "scanned");
  report.summary = { selected: CONTROLS.length, attempted: CONTROLS.length, scanned: scanned.length,
    errors: CONTROLS.length - scanned.length,
    archiveChecksumsVerified: scanned.filter(row => row.result.artifacts[0].checksumStatus === "verified").length,
    verified: scanned.filter(row => row.result.artifacts[0].status === "verified").length,
    artifactVerificationIncomplete: scanned.filter(row => row.result.artifacts[0].status !== "verified").length,
    artifactCollectionComplete: scanned.filter(row => row.result.artifactCoverage?.complete === true).length,
    verdicts: { review: scanned.filter(row => row.result.decision === "review").length, block: scanned.filter(row => row.result.decision === "block").length },
    metrics: null };
  report.completedAt = new Date().toISOString();
  return report;
}
function parseArgs(args) {
  const options = {};
  for (let i = 0; i < args.length; i++) {
    if (args[i] === "--run-network" && !options.runNetwork) options.runNetwork = true;
    else if (args[i] === "--manifest-sha256" && !options.manifestSha256 && /^[a-f0-9]{64}$/.test(args[i + 1] || "")) options.manifestSha256 = args[++i];
    else if (["--output", "--capture-dir", "--replay-dir"].includes(args[i]) && args[i + 1] && !args[i + 1].startsWith("--")) {
      const key = { "--output": "output", "--capture-dir": "captureDir", "--replay-dir": "replayDir" }[args[i]];
      if (options[key]) throw new Error("Repeated validation option");
      options[key] = path.resolve(args[++i]);
    }
    else throw new Error("Unknown or incomplete validation option");
  }
  if ((options.captureDir && options.runNetwork !== true) || (options.replayDir && (options.runNetwork || options.captureDir || !/^[a-f0-9]{64}$/.test(options.manifestSha256 || ""))) || (options.manifestSha256 && !options.replayDir)) throw new Error("Conflicting capture/replay options");
  return options;
}
async function main() {
  const options = parseArgs(process.argv.slice(2));
  if (options.output) { try { await fs.lstat(options.output); throw new Error("Output already exists"); } catch (error) { if (error.code !== "ENOENT") throw error; } }
  const report = await runValidation(options, { progress: (name, status) => process.stderr.write(`${name}: ${status}\n`) });
  const output = JSON.stringify(report, null, 2) + "\n";
  if (options.output) await fs.writeFile(options.output, output, { flag: "wx", mode: 0o600 });
  else process.stdout.write(output);
  if (report.summary.errors || report.summary.artifactVerificationIncomplete || report.capture?.complete === false) process.exitCode = 1;
}
if (require.main === module) main().catch(() => { process.stderr.write("Public Cargo validation did not complete; no raw errors or source returned.\n"); process.exitCode = 1; });
module.exports = { CONTROLS, runValidation, indexPin, parseArgs };
