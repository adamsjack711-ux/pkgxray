"use strict";

// Trusted host adapter for the existing offline VSIX comparison prototype.
// Target archives are data. Only the separate, explicitly requested Jev phase
// may use the network, after static workers and comparison identity finish.
const fs = require("node:fs/promises");
const path = require("node:path");
const { readVsixBytes, readZip } = require("./vsix/archive");
const { Comparisons } = require("./vsix/jobs");
const { text, SOURCE_LIMITS } = require("./vsix/compare");
const { computeRiskBands } = require("./auditor");
const { authorizationFor } = require("./approval-policy");
const comparisons = new Comparisons();
const SEMANTIC_GAP = "VSIX publisher trust, extension-host behavior, native code, transitive dependencies and runtime downloads are not fully verified";

async function capture(file, signal, expected) {
  if (typeof file !== "string" || !file || file.includes("\0")) throw new Error("VSIX scan requires two local archive paths");
  signal?.throwIfAborted();
  const requested = path.resolve(file);
  if (!(await fs.lstat(requested)).isFile()) throw new Error("VSIX input must be a regular file, not a link or special file");
  const canonical = await fs.realpath(requested);
  if (expected !== undefined && canonical !== expected) throw new Error("Authorized archive path changed before collection");
  const bytes = await readVsixBytes(canonical, { expectedPath: canonical });
  signal?.throwIfAborted();
  return bytes;
}

// Reuse the exact files selected by the offline static scan. This avoids an
// advisory silently inspecting different artifact bytes or claiming a broader
// source coverage than the comparison actually established.
function selectedSource(bytes, scan, side) {
  const archive = readZip(bytes), sourceFiles = Object.create(null), omissions = [];
  const omissionCounts = Object.create(null);
  const omit = (message, category) => { omissions.push(message); omissionCounts[category] = (omissionCounts[category] || 0) + 1; };
  let scannedBytes = 0;
  for (const file of scan.analyzed) {
    const entry = archive.entries.get(file), content = entry && text(entry);
    if (!entry || content === null || entry.size > SOURCE_LIMITS.file ||
        Object.keys(sourceFiles).length >= SOURCE_LIMITS.files || scannedBytes + entry.size > SOURCE_LIMITS.total) {
      omit(`${side}/${file}: source was outside the supported text budget`, "adapter-source-budget"); continue;
    }
    sourceFiles[`${side}/${file}`] = content; scannedBytes += entry.size;
  }
  const categories = new Map([
    ["Native/WASM inventory and hashes only; no disassembly or behavioral analysis", "native-inventory-only"],
    ["Opaque executable inventory and hashes only; no text inspection", "opaque-executable-inventory-only"],
    ["Unsupported executable language; inventory/hash and text excerpt only", "unsupported-executable-language"],
    ["Content hash comparison only; no semantic analysis", "content-hash-only"],
    ["Static source-analysis budget exceeded", "static-source-budget"],
    ["Not valid UTF-8 text", "invalid-text"]
  ]);
  for (const omitted of scan.notAnalyzed) omit(`${side}/${omitted.file}: ${omitted.reason}`, categories.get(omitted.reason) || "scanner-unavailable");
  return { sourceFiles, scannedBytes, omissions, omissionCounts };
}

function comparisonSummary(comparison) {
  // Full prototype diff rows, observed manifest values, import literals and
  // activation metadata can contain source/credentials under arbitrary keys.
  // They intentionally do not cross this adapter's public-result boundary.
  return {
    reviewId: comparison.reviewId,
    scannerBuildId: comparison.scannerBuildId,
    prototypeBuildId: comparison.prototypeBuildId,
    identity: comparison.identity,
    versions: comparison.versions,
    artifacts: comparison.artifacts,
    rawVerdict: comparison.verdict,
    beforeStaticVerdict: comparison.scans.before.report?.verdict || "unavailable",
    afterStaticVerdict: comparison.scans.after.report?.verdict || "unavailable",
    counts: { changes: comparison.findings.length, inventoryFiles: comparison.inventory.length,
      declaredEntrypoints: comparison.entryPoints.length,
      introducedScannerFindings: comparison.scannerDelta.introduced.length,
      removedScannerFindings: comparison.scannerDelta.removed.length },
    metadata: { before: comparison.metadata.before.status, after: comparison.metadata.after.status },
    supportedChecksComplete: comparison.coverage.completeForSupportedChecks,
    installationAuthorized: false
  };
}

async function scanVsixUpdate(beforePath, afterPath, options = {}) {
  if (![undefined, "preview", "live"].includes(options.jevReview)) throw new Error("jevReview must be preview or live");
  const before = await capture(beforePath, options.signal, options.expectedBaselinePath), after = await capture(afterPath, options.signal, options.expectedTargetPath);
  let comparison;
  try { comparison = await comparisons.run(before, after, { signal: options.signal }); }
  catch {
    options.signal?.throwIfAborted();
    // Parser errors may quote malformed manifest bytes. Do not turn a local
    // archive scan into an error-message source read over remote adapters.
    throw new Error("VSIX static comparison failed supported-format or resource checks; no source evidence returned");
  }
  options.signal?.throwIfAborted();
  const oldSource = selectedSource(before, comparison.scans.before, "before");
  const newSource = selectedSource(after, comparison.scans.after, "after");
  const sourceFiles = Object.assign(Object.create(null), oldSource.sourceFiles, newSource.sourceFiles);
  const omissionCounts = { ...oldSource.omissionCounts };
  for (const [category, count] of Object.entries(newSource.omissionCounts)) omissionCounts[category] = (omissionCounts[category] || 0) + count;
  const sourceCoverage = {
    complete: false, behavioralScope: "local-vsix-update-static-prototype",
    scannedFiles: Object.keys(sourceFiles).length, scannedBytes: oldSource.scannedBytes + newSource.scannedBytes,
    skippedFiles: oldSource.omissions.length + newSource.omissions.length, truncatedFiles: 0,
    omissionCounts,
    sourceLimitsPerArchive: SOURCE_LIMITS,
    scriptTextFiles: comparison.scans.before.scriptTextFiles.length + comparison.scans.after.scriptTextFiles.length,
    reasons: [SEMANTIC_GAP, ...oldSource.omissions, ...newSource.omissions]
  };
  const findings = (comparison.scans.after.report?.findings || []).map(f => ({
    severity: f.severity, category: f.category, file: `after/${f.file}`,
    line: f.line, snippet: f.snippet, rationale: f.rationale
  }));
  for (const change of comparison.findings) findings.push({ severity: change.severity,
    category: change.category, file: `after/${change.file}`, snippet: change.snippet,
    rationale: change.rationale });
  findings.push({ severity: "medium", category: "unsupported-behavior", file: "VSIX_UPDATE",
    snippet: SEMANTIC_GAP,
    rationale: "This experimental local update comparison never loads or installs an extension. It cannot establish complete extension behavior or authenticate the publisher and never issues installation approval." });
  if (comparison.scans.after.error) findings.push({ severity: "medium", category: "incomplete-source-scan", file: "VSIX_UPDATE",
    snippet: comparison.scans.after.error, rationale: "The new archive static scanner did not complete; review remains mandatory." });
  const verdict = comparison.verdict === "block" || comparison.scans.after.report?.verdict === "block" ? "block" : "review";
  const report = { schemaVersion: 1, packageName: comparison.identity, verdict, grade: "N/A", score: null,
    parameters: {}, summary: verdict === "block" ? "The proposed VSIX contains blocking static evidence." : "VSIX update comparison requires behavioral and publisher-trust review.",
    findings, riskBands: computeRiskBands(findings) };
  const result = { schemaVersion: 1, surface: "vsix", report, decision: verdict, allowed: false,
    installationApproval: false, comparison: comparisonSummary(comparison), sourceFiles, sourceCoverage,
    assessment: { installationAuthorized: false, authorization: authorizationFor(report, { sourceCoverage }),
      checks: { source: "partial", comparison: "completed", vulnerabilities: "not-requested", publisher: "not-verified" } } };
  // Static identity and authorization are finalized first. Jev is deliberately
  // outside the offline workers and absent unless the trusted caller requests it.
  if (options.jevReview) result.jevReview = await require("./jev-review").reviewWithJev(
    { sourceFiles, sourceCoverage }, report,
    { ...options.jevOptions, dryRun: options.jevReview === "preview", signal: options.signal });
  options.signal?.throwIfAborted();
  return result;
}
module.exports = { scanVsixUpdate };
