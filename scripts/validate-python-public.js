#!/usr/bin/env node
"use strict";

// Fixed public wheel controls, inspected only as data. Default mode plans the
// cohort without registry requests. No package install, import or Jev upload.
const fs = require("node:fs/promises");
const path = require("node:path");
const crypto = require("node:crypto");
const { execFileSync } = require("node:child_process");
const { BUILD_ID } = require("../src/artifact");
const { normalizePypiName } = require("../src/lockfile");
const CONTROLS = Object.freeze([
  ["six", "1.17.0"], ["packaging", "24.2"], ["attrs", "24.3.0"],
  ["certifi", "2024.12.14"], ["charset-normalizer", "3.4.1"],
  ["idna", "3.10"], ["tomli", "2.2.1"], ["typing-extensions", "4.12.2"]
].map(([name, version]) => Object.freeze({ name, version, reference: `pypi:${name}@${version}` })));
const LABEL_POLICY = "Established-package controls selected before scanning; assumed/unlabelled, not independently certified benign. No false-positive rate, recall, prevalence or detection-accuracy denominator.";
const SELECTION = "Eight declared exact-version public PyPI controls; one wheel each using the existing universal-wheel preference. No replacement on acquisition or scan failure and no selection by verdict.";
const ROOT = path.resolve(__dirname, "..");
const sha = value => crypto.createHash("sha256").update(value).digest("hex");
const fixedOptions = () => ({ pypiArtifact: "wheel", vulnerabilityCheck: false,
  githubMetadata: false, githubDiff: false, provenance: false, keepStaging: false,
  sourceScan: true, scanDependencies: false, policy: "safe-only" });
function safeName(value) { return typeof value === "string" ? value.replace(/[\x00-\x1f\x7f]/g, "").slice(0, 1024) : null; }
function categoryCounts(findings) {
  const counts = Object.create(null);
  for (const finding of findings) {
    const severity = ["critical", "high", "medium", "low", "info"].includes(finding.severity) ? finding.severity : "unknown";
    const category = typeof finding.category === "string" && /^[a-z0-9-]{1,100}$/.test(finding.category) ? finding.category : "unknown";
    const key = `${severity}:${category}`; counts[key] = (counts[key] || 0) + 1;
  }
  return counts;
}
function errorCategory(error) {
  const message = String(error?.message || "");
  if (/^Wheel RECORD rejected:/.test(message)) return "wheel-record-rejected";
  if (/^Wheel rejected:/.test(message)) return "wheel-archive-rejected";
  if (/integrity mismatch/i.test(message)) return "registry-integrity-rejected";
  if (/identity/i.test(message)) return "artifact-identity-rejected";
  if (/HTTP|request|network|socket|timeout|deadline|ECONN|ENOTFOUND|certificate/i.test(message)) return "acquisition-network-error";
  return "guard-incomplete";
}
function coverageReason(reason) {
  const text = String(reason);
  const kinds = [
    [/unsupported Python binary/, "unsupported-python-binary"], [/wheel script behavior/, "wheel-script-behavior-review"],
    [/Python path\/startup/, "python-startup-review"], [/file limit/, "source-file-limit"], [/scan byte limit/, "source-byte-limit"],
    [/inventory entry limit/, "inventory-limit"], [/truncated/, "truncated-source"], [/runtime target escapes/, "runtime-path-escape"],
    [/unresolved runtime/, "unresolved-runtime-reference"], [/unsupported runtime/, "unsupported-runtime-syntax"], [/source changed/, "source-changed"]
  ];
  return { category: kinds.find(([pattern]) => pattern.test(text))?.[1] || "other-collection-limitation", reasonSha256: sha(text) };
}
function sourceCoverage(coverage = {}) {
  return { complete: coverage.complete === true,
    scannedFiles: Number.isSafeInteger(coverage.scannedFiles) ? coverage.scannedFiles : null,
    inventoryFiles: Number.isSafeInteger(coverage.inventoryFiles) ? coverage.inventoryFiles : null,
    skippedFiles: Number.isSafeInteger(coverage.skippedFiles) ? coverage.skippedFiles : null,
    truncatedFiles: Number.isSafeInteger(coverage.truncatedFiles) ? coverage.truncatedFiles : null,
    behavioralScope: safeName(coverage.behavioralScope), artifactScope: safeName(coverage.artifactScope),
    // Some collector reasons embed arbitrary referenced target text. Retain
    // categories and hashes instead of accidentally persisting source fragments.
    limitations: Array.isArray(coverage.reasons) ? coverage.reasons.slice(0, 600).map(coverageReason) : [],
    reasonsOmitted: Math.max(0, (coverage.reasons?.length || 0) - 600) };
}
function summarize(pin, result) {
  const resolved = result?.resolved, artifactHash = resolved?.sha256;
  const expectedIntegrity = typeof artifactHash === "string" && /^[a-f0-9]{64}$/.test(artifactHash)
    ? `sha256-${Buffer.from(artifactHash, "hex").toString("base64")}` : null;
  if (!resolved || resolved.archiveFormat !== "wheel" || normalizePypiName(resolved.packageName || "") !== pin.name ||
      resolved.version !== pin.version || !expectedIntegrity || resolved.integrity !== expectedIntegrity || resolved.wheelRecordIntegrity?.status !== "verified") {
    throw new Error("Required wheel identity/integrity checks did not complete");
  }
  const findings = result.report?.findings || [];
  const fileNames = Object.keys(result.sourceFiles || {}).sort();
  const checks = result.assessment?.checks || {};
  return { ...pin, label: "established-control-unlabelled", status: "scanned",
    artifact: { filename: safeName(resolved.artifactFilename), sha256: artifactHash,
      registryIntegrity: resolved.integrity, registryIntegrityVerified: true,
      wheelRecord: { status: "verified", recordPath: safeName(resolved.wheelRecordIntegrity.recordPath),
        filesVerified: resolved.wheelRecordIntegrity.filesVerified,
        algorithms: resolved.wheelRecordIntegrity.algorithms,
        signatureVerification: resolved.wheelRecordIntegrity.signatureVerification,
        publisherAuthenticated: false } },
    scannerBuildId: result.assessment?.engine?.buildId || BUILD_ID,
    verdict: ["safe", "review", "block"].includes(result.report?.verdict) ? result.report.verdict : "unknown",
    decision: ["allow", "review", "block"].includes(result.decision) ? result.decision : "unknown",
    checks: { source: checks.source || "unknown", wheelRecord: checks.wheelRecord || "unknown",
      vulnerabilities: checks.vulnerabilities || "disabled", directDependencies: checks.directDependencies || "not-requested",
      githubMetadata: "disabled", githubDiff: "disabled", provenance: checks.provenance || "not-requested", jev: "disabled" },
    authorization: { mandatoryHoldReasons: result.assessment?.authorization?.mandatoryHoldReasons || [],
      behavioralCoverage: result.assessment?.authorization?.behavioralCoverage || "partial", installationAuthorized: false },
    analysisLimitations: findings.filter(f => f.category === "unsupported-behavior" && /resource bound|limit reached/i.test(`${f.rationale || ""} ${f.snippet || ""}`))
      .slice(0, 200).map(f => ({ category: "python-source-signal-resource-bound", file: safeName(f.file) })),
    coverage: sourceCoverage(result.sourceCoverage), scannedFileNames: fileNames.slice(0, 600).map(safeName),
    scannedFileNamesOmitted: Math.max(0, fileNames.length - 600), findingCounts: categoryCounts(findings),
    // Classification/locations only: never copy snippets, source, requests or model content.
    findings: findings.slice(0, 200).map(f => ({ severity: ["critical", "high", "medium", "low", "info"].includes(f.severity) ? f.severity : "unknown",
      category: /^[a-z0-9-]{1,100}$/.test(f.category || "") ? f.category : "unknown", file: safeName(f.file), line: Number.isSafeInteger(f.line) ? f.line : null })),
    findingsOmitted: Math.max(0, findings.length - 200) };
}
async function runValidation(options = {}, trusted = {}) {
  const live = options.runNetwork === true;
  const at = trusted.now || (() => new Date().toISOString());
  const startedAt = at();
  const report = { schemaVersion: 1, cohortId: "python-public-eight-v1", cohortSha256: sha(JSON.stringify(CONTROLS)),
    mode: live ? "network-static-scan" : "offline-plan", selection: SELECTION, labelPolicy: LABEL_POLICY,
    sourceContentReturned: false, packageCodeExecuted: false, packagesInstalled: false, jevRequested: false,
    engine: { name: "pkgxray", version: require("../package.json").version, buildId: BUILD_ID },
    nodeVersion: process.version, platform: process.platform, architecture: process.arch,
    runnerSha256: sha(await fs.readFile(__filename)), startedAt, rows: [] };
  try { report.sourceRevision = execFileSync("git", ["rev-parse", "HEAD"], { cwd: ROOT, encoding: "utf8" }).trim();
    report.worktreeDirtyAtStart = Boolean(execFileSync("git", ["status", "--porcelain"], { cwd: ROOT, encoding: "utf8" }).trim()); }
  catch { report.sourceRevision = null; report.worktreeDirtyAtStart = null; }
  if (!live) {
    report.rows = CONTROLS.map(pin => ({ ...pin, label: "established-control-unlabelled", status: "planned" }));
    report.summary = { planned: CONTROLS.length, attempted: 0, scanned: 0, errors: 0, metrics: null };
  } else {
    const guard = trusted.guard || require("../src/quarantine").guardExtension;
    // Sequential acquisition keeps pressure and the number of staged artifacts bounded.
    for (const pin of CONTROLS) {
      try { report.rows.push(summarize(pin, await guard(pin.reference, fixedOptions()))); }
      catch (error) { report.rows.push({ ...pin, label: "established-control-unlabelled", status: "scan-error",
        errorCategory: errorCategory(error), error: "The guard did not complete required checks; no substitute case was selected." }); }
      trusted.progress?.(pin.reference, report.rows[report.rows.length - 1].status);
    }
    report.summary = { planned: CONTROLS.length, attempted: CONTROLS.length,
      scanned: report.rows.filter(row => row.status === "scanned").length,
      errors: report.rows.filter(row => row.status === "scan-error").length,
      verdicts: Object.fromEntries(["safe", "review", "block", "unknown"].map(v => [v, report.rows.filter(row => row.verdict === v).length])),
      sourceSignalBudgetLimitedCases: report.rows.filter(row => row.analysisLimitations?.length).length,
      highOrCriticalFindings: report.rows.reduce((n,row) => n + Object.entries(row.findingCounts || {}).filter(([key])=>/^(high|critical):/.test(key)).reduce((m,[,count])=>m+count,0),0), metrics: null };
  }
  report.completedAt = at();
  return report;
}
function parseArgs(argv) {
  const options = { runNetwork: false, output: null };
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--run-network") options.runNetwork = true;
    else if (argv[i] === "--output") { options.output = argv[++i]; if (!options.output || options.output.startsWith("--")) throw new Error("--output requires a new JSON file path"); }
    else if (argv[i] === "--help" || argv[i] === "-h") options.help = true;
    else throw new Error("Unknown validation option");
  }
  return options;
}
async function main(argv = process.argv.slice(2)) {
  const options = parseArgs(argv);
  if (options.help) { process.stdout.write("Usage: node scripts/validate-python-public.js [--run-network] [--output new-results.json]\nDefault: fixed-cohort offline plan. Network mode downloads only the eight public wheels, never installs/imports/uploads them.\n"); return; }
  const report = await runValidation(options, { progress: (reference,status) => process.stderr.write(`${reference}: ${status}\n`) });
  const output = JSON.stringify(report, null, 2) + "\n";
  if (options.output) { const target = path.resolve(options.output); await fs.mkdir(path.dirname(target), { recursive: true }); await fs.writeFile(target, output, { flag: "wx", mode: 0o600 }); }
  else process.stdout.write(output);
  if (report.summary.errors) process.exitCode = 1;
}
if (require.main === module) main().catch(() => { process.stderr.write("Public Python validation failed; no source, credentials or raw error bodies are printed.\n"); process.exitCode = 1; });
module.exports = { CONTROLS, runValidation, summarize, parseArgs, main };
