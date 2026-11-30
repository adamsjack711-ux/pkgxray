#!/usr/bin/env node
"use strict";

// Fixed exact-version public controls. Downloads are data, never Go programs.
const fs = require("node:fs/promises");
const os = require("node:os");
const path = require("node:path");
const crypto = require("node:crypto");
const { execFileSync } = require("node:child_process");
const { BUILD_ID } = require("../src/artifact");
const { requestText } = require("../src/http-client");
const { createUpstreamPolicy } = require("../src/cache-upstream-policy");
const ROOT = path.resolve(__dirname, "..");
const sha = value => crypto.createHash("sha256").update(value).digest("hex");
const CONTROLS = Object.freeze([
  ["github.com/google/uuid", "v1.6.0"], ["github.com/gorilla/mux", "v1.8.1"], ["github.com/go-chi/chi/v5", "v5.2.1"]
].map(([name, version]) => Object.freeze({ name, version, lookupUrl: `https://sum.golang.org/lookup/${name}@${version}` })));
function checksumPin(pin, body) {
  const records = body.split("\n").map(line => line.trim().split(/\s+/));
  const checksum = version => {
    const matches = records.filter(fields => fields.length === 3 && fields[0] === pin.name && fields[1] === version);
    if (matches.length !== 1 || !/^h1:[A-Za-z0-9+/]{43}=$/.test(matches[0][2]) ||
        Buffer.from(matches[0][2].slice(3), "base64").toString("base64") !== matches[0][2].slice(3)) throw new Error("Missing or ambiguous exact checksum record");
    return matches[0][2];
  };
  return { ...pin, archiveH1: checksum(pin.version), goModH1: checksum(pin.version + "/go.mod"),
    lookupBodySha256: sha(body), checksumDatabaseSignatureVerified: false };
}
async function lookup(pin) {
  const target = createUpstreamPolicy("https://sum.golang.org")(pin.lookupUrl);
  const response = await requestText(target.url, { lookup: target.lookup, timeoutMs: 15000, maxBytes: 64 * 1024 });
  if (response.statusCode !== 200) throw new Error("Checksum metadata unavailable");
  return response.body;
}
function coverage(value) {
  if (!value) return null;
  const keys = ["requested", "complete", "candidates", "selected", "verified", "sourceFiles", "sourceBytes", "omitted",
    "goChecksumsVerified", "nativeBehaviorModeled", "scannedFiles", "scannedBytes", "skippedFiles", "inventoryEntries"];
  return { ...Object.fromEntries(keys.filter(key => typeof value[key] === "boolean" || Number.isSafeInteger(value[key])).map(key => [key, value[key]])),
    reasonCount: value.reasons?.length || 0, reasonSha256: (value.reasons || []).map(reason => sha(String(reason))) };
}
function projection(result, pin) {
  if (result.installationApproval !== false || !["review", "block"].includes(result.decision)) throw new Error("Invalid authority");
  const artifacts = (result.artifacts || []).filter(row => row.ecosystem === "Go" || row.name === pin.name);
  if (artifacts.length !== 1 || artifacts[0].name !== pin.name || artifacts[0].version !== pin.version) throw new Error("Missing exact Go artifact result");
  const row = artifacts[0];
  if (row.ecosystem !== "Go") throw new Error("Wrong artifact ecosystem");
  if (row.expectedH1 !== pin.archiveH1 || (row.checksumStatus === "verified" && row.h1 !== pin.archiveH1)) throw new Error("Exact archive checksum binding missing");
  if (row.goModChecksumStatus === "verified" && (row.expectedGoModH1 !== pin.goModH1 || row.goModH1 !== pin.goModH1)) throw new Error("Exact metadata checksum binding missing");
  const fields = ["name", "version", "ecosystem", "status", "checksumStatus", "sourceStatus", "identityStatus", "archiveBytes", "expectedH1", "h1", "sha256", "expectedGoModH1", "goModH1", "goModChecksumStatus"];
  const artifact = Object.fromEntries(fields.filter(key => row[key] !== undefined).map(key => [key, row[key]]));
  for (const [key, allowed] of Object.entries({ status: ["verified", "review", "failed"], checksumStatus: ["verified", "not-verified", "mismatch"],
    sourceStatus: ["completed", "partial", "not-inspected"], identityStatus: ["matched", "not-verified", "mismatch"], goModChecksumStatus: ["verified", "not-verified", "mismatch"] })) {
    if (artifact[key] !== undefined && !allowed.includes(artifact[key])) artifact[key] = "unknown";
  }
  if (artifact.archiveBytes !== undefined && (!Number.isSafeInteger(artifact.archiveBytes) || artifact.archiveBytes < 0)) artifact.archiveBytes = null;
  // Values above come from fixed pins, digest fields and scanner-authored enums;
  // never project arbitrary artifact metadata, paths, source or raw error text.
  for (const key of ["expectedH1", "h1", "expectedGoModH1", "goModH1"]) if (artifact[key] !== undefined && artifact[key] !== null && !/^h1:[A-Za-z0-9+/]{43}=$/.test(artifact[key])) throw new Error("Invalid digest result");
  if (artifact.sha256 !== undefined && artifact.sha256 !== null && !/^[a-f0-9]{64}$/.test(artifact.sha256)) throw new Error("Invalid archive digest");
  artifact.sourceCoverage = coverage(row.sourceCoverage); artifact.publisherAuthenticated = false;
  if (artifact.status === "verified" && (artifact.checksumStatus !== "verified" || artifact.identityStatus !== "matched")) throw new Error("Incomplete artifact cannot be counted verified");
  if (artifact.status === "verified" && (artifact.goModChecksumStatus !== "verified" || artifact.expectedGoModH1 !== pin.goModH1 || artifact.goModH1 !== pin.goModH1)) throw new Error("Selected metadata checksum was not verified");
  if (artifact.status === "verified" && (!["completed","partial"].includes(artifact.sourceStatus) ||
      !/^[a-f0-9]{64}$/.test(artifact.sha256 || "") || !Number.isSafeInteger(artifact.archiveBytes) || artifact.archiveBytes < 1 ||
      typeof row.sourceCoverage?.complete !== "boolean" ||
      ["scannedFiles","scannedBytes","skippedFiles"].some(key=>!Number.isSafeInteger(row.sourceCoverage[key])||row.sourceCoverage[key]<0) ||
      (artifact.sourceStatus === "completed") !== row.sourceCoverage.complete)) throw new Error("Verified artifact observation is incomplete");
  const findingCounts = {};
  for (const finding of result.report?.findings || []) {
    const key = `${finding.severity}:${finding.category}`;
    if (/^(?:critical|high|medium|low|info):[a-z0-9-]{1,100}$/.test(key)) findingCounts[key] = (findingCounts[key] || 0) + 1;
  }
  return { decision: result.decision, installationApproval: false, artifactCoverage: coverage(result.artifactCoverage), artifact, findingCounts };
}
async function runValidation(options = {}, trusted = {}) {
  const report = { schemaVersion: 1, cohortId: "go-public-three-v1", cohortSha256: sha(JSON.stringify(CONTROLS)),
    mode: options.runNetwork === true ? "network-static-scan" : "offline-plan", recordedAt: new Date().toISOString(),
    selection: "Three exact module versions selected before artifact scanning; same public project/version choices as the source cohort; no replacement on failure.",
    labelPolicy: "Unlabelled controls; no safety, recall or false-positive estimate. Lookup data is observed over HTTPS; checksum database signatures are not verified.",
    runnerSha256: sha(await fs.readFile(__filename)), scannerBuildId: BUILD_ID, node: process.version,
    targetsExecuted: false, installed: false, jevRequested: false, sourceContentReturned: false, rows: [] };
  report.sourceRevision = execFileSync("git", ["rev-parse", "HEAD"], { cwd: ROOT, encoding: "utf8" }).trim();
  report.worktreeDirtyAtStart = Boolean(execFileSync("git", ["status", "--porcelain"], { cwd: ROOT, encoding: "utf8" }).trim());
  if (options.runNetwork !== true) {
    report.rows = CONTROLS.map(pin => ({ ...pin, status: "planned" }));
    report.summary = { selected: 3, attempted: 0, scanned: 0, errors: 0, metrics: null }; return report;
  }
  for (const pin of CONTROLS) {
    try { report.rows.push({ ...checksumPin(pin, await (trusted.lookup || lookup)(pin)), status: "pinned" }); }
    catch { report.rows.push({ ...pin, status: "lookup-error", errorCategory: "exact-checksum-record-unavailable" }); }
  }
  const scan = trusted.scan || require("../src/rust-go-scan").scanRustGo;
  for (const row of report.rows) {
    if (row.status !== "pinned") continue;
    let directory;
    try {
      directory = await fs.mkdtemp(path.join(os.tmpdir(), "pkgxray-go-public-")); await fs.chmod(directory, 0o700);
      const sum = `${row.name} ${row.version} ${row.archiveH1}\n${row.name} ${row.version}/go.mod ${row.goModH1}\n`;
      row.goSumSha256 = sha(sum);
      const target = path.join(directory, "go.sum"); await fs.writeFile(target, sum, { mode: 0o600 });
      row.result = projection(await scan(target, { verifyArtifacts: true, vulnerabilityCheck: false, signal: AbortSignal.timeout(20000) }), row);
      row.status = "scanned";
    } catch { row.status = "scan-error"; row.errorCategory = "go-artifact-inspection-incomplete"; }
    finally { if (directory) await fs.rm(directory, { recursive: true, force: true }); }
    trusted.progress?.(row.name, row.status);
  }
  const scanned = report.rows.filter(row => row.status === "scanned");
  report.summary = { selected: CONTROLS.length, attempted: CONTROLS.length, scanned: scanned.length, errors: CONTROLS.length - scanned.length,
    verifiedArtifacts: scanned.filter(row => row.result.artifact.status === "verified").length,
    archiveChecksumsVerified: scanned.filter(row => row.result.artifact.checksumStatus === "verified").length,
    goModChecksumsVerified: scanned.filter(row => row.result.artifact.goModChecksumStatus === "verified").length,
    artifactCollectionComplete: scanned.filter(row => row.result.artifactCoverage?.complete === true).length,
    verdicts: { review: scanned.filter(row => row.result.decision === "review").length, block: scanned.filter(row => row.result.decision === "block").length }, metrics: null };
  report.completedAt = new Date().toISOString(); return report;
}
function parseArgs(args) {
  const options = {};
  for (let i = 0; i < args.length; i++) {
    if (args[i] === "--run-network" && !options.runNetwork) options.runNetwork = true;
    else if (args[i] === "--output" && !options.output && args[i + 1] && !args[i + 1].startsWith("--")) options.output = path.resolve(args[++i]);
    else throw new Error("Unknown or incomplete validation option");
  }
  return options;
}
async function main() {
  const options = parseArgs(process.argv.slice(2));
  if (options.output) { try { await fs.lstat(options.output); throw new Error("Output already exists"); } catch (error) { if (error.code !== "ENOENT") throw error; } }
  const report = await runValidation(options, { progress: (name, status) => process.stderr.write(`${name}: ${status}\n`) });
  const output = JSON.stringify(report, null, 2) + "\n";
  if (options.output) await fs.writeFile(options.output, output, { flag: "wx", mode: 0o600 }); else process.stdout.write(output);
  if (report.summary.errors || (options.runNetwork && report.summary.verifiedArtifacts !== CONTROLS.length)) process.exitCode = 1;
}
if (require.main === module) main().catch(() => { process.stderr.write("Public Go validation did not complete; no source or raw error bodies returned.\n"); process.exitCode = 1; });
module.exports = { CONTROLS, checksumPin, projection, runValidation, parseArgs };
