"use strict";

// Trusted host adapter for the existing offline VSIX comparison prototype.
// Target archives are data. Only the separate, explicitly requested Jev phase
// may use the network, after static workers and comparison identity finish.
const fs = require("node:fs/promises");
const path = require("node:path");
const { readVsixBytes, readZip } = require("../examples/vsix-review/archive");
const { Comparisons } = require("../examples/vsix-review/jobs");
const { text, SOURCE_LIMITS } = require("../examples/vsix-review/compare");
const { computeRiskBands } = require("./auditor");
const { authorizationFor } = require("./approval-policy");
const comparisons = new Comparisons();
const SEMANTIC_GAP = "VSIX publisher trust, extension-host behavior, native code, transitive dependencies and runtime downloads are not fully verified";

async function capture(file, signal) {
  if (typeof file !== "string" || !file || file.includes("\0")) throw new Error("VSIX scan requires two local archive paths");
  signal?.throwIfAborted();
  const requested = path.resolve(file);
  if (!(await fs.lstat(requested)).isFile()) throw new Error("VSIX input must be a regular file, not a link or special file");
  const canonical = await fs.realpath(requested);
  const bytes = await readVsixBytes(canonical);
  signal?.throwIfAborted();
  return bytes;
}

// Reuse the exact files selected by the offline static scan. This avoids an
// advisory silently inspecting different artifact bytes or claiming a broader
// source coverage than the comparison actually established.
function selectedSource(bytes, scan, side) {
  const archive = readZip(bytes), sourceFiles = Object.create(null), omissions = [];
  let scannedBytes = 0;
  for (const file of scan.analyzed) {
    const entry = archive.entries.get(file), content = entry && text(entry);
    if (!entry || content === null || entry.size > SOURCE_LIMITS.file ||
        Object.keys(sourceFiles).length >= SOURCE_LIMITS.files || scannedBytes + entry.size > SOURCE_LIMITS.total) {
      omissions.push(`${side}/${file}: source was outside the supported text budget`); continue;
    }
    sourceFiles[`${side}/${file}`] = content; scannedBytes += entry.size;
  }
  for (const omitted of scan.notAnalyzed) omissions.push(`${side}/${omitted.file}: ${omitted.reason}`);
  return { sourceFiles, scannedBytes, omissions };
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
  const before = await capture(beforePath, options.signal), after = await capture(afterPath, options.signal);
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
  const sourceCoverage = {
    complete: false, behavioralScope: "local-vsix-update-static-prototype",
    scannedFiles: Object.keys(sourceFiles).length, scannedBytes: oldSource.scannedBytes + newSource.scannedBytes,
    skippedFiles: oldSource.omissions.length + newSource.omissions.length, truncatedFiles: 0,
    sourceLimitsPerArchive: SOURCE_LIMITS,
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
