"use strict";

const { normalizeEvidence } = require("./audit/evidence");
const { auditFiles } = require("./audit/file-audit");
const { renderMarkdown } = require("./audit/markdown");
const { auditMetadata } = require("./audit/metadata");
const { VERDICT_ORDER, computeRiskBands, decideVerdict, gradeEvidence, letterGrade, summarizeVerdict, compareFindings } = require("./audit/scoring");
const { SELF_CANONICAL, isVerifiedSelfScan, applySelfScanDowngrade } = require("./audit/self-scan");
const { clip } = require("./audit/text");

function auditEvidence(input, options = {}) {
  const evidence = normalizeEvidence(input);
  const findings = [];

  // Collector-owned context only; raw evidence cannot grant neutral-only scope.
  const textOnlySourceFiles = options.textOnlySourceFiles instanceof Set ? new Set(options.textOnlySourceFiles) : new Set();
  auditMetadata({ ...evidence, sourceFiles: evidence.sourceFiles.filter(file => !textOnlySourceFiles.has(file.path)) }, findings);
  auditFiles(evidence.sourceFiles, findings, evidence, textOnlySourceFiles);

  // Opt-in typosquat heuristic. Enablement threads from config/CLI through
  // `options.typosquat` (true, or an object carrying maxDistance/minLen tuning —
  // the shape validateConfig produces); evidence-level `typosquat: true` remains
  // a per-input opt-in for raw-evidence callers. Off by default: edit-distance
  // against popular names has a high false-positive rate on short names.
  const typosquat = options.typosquat || evidence.typosquat;
  if (typosquat) {
    const { typosquatFindings } = require("./typosquat");
    findings.push(
      ...typosquatFindings(evidence.packageName, typeof typosquat === "object" ? typosquat : {})
    );
  }

  // The antivirus-flags-itself downgrade — see isVerifiedSelfScan in audit/self-scan.js.
  // Runs after all inspectors so it sees the final severity of every finding,
  // and before decideVerdict so the verdict reflects the downgrades.
  if (isVerifiedSelfScan(evidence)) {
    applySelfScanDowngrade(findings);
  }

  if (evidence.sourceFiles.length === 0) {
    findings.push({
      severity: "info",
      category: "missing-evidence",
      file: "SOURCE_FILES",
      snippet: "No source files were provided.",
      rationale:
        "The extension cannot be cleared without source files, package scripts, and metadata."
    });
  }

  if (evidence.sourceCoverage && evidence.sourceCoverage.complete === false) {
    findings.push({ severity: "medium", category: "incomplete-source-scan", file: "SOURCE_FILES",
      snippet: (evidence.sourceCoverage.reasons || []).join("; "),
      rationale: "Source coverage is incomplete: " + ((evidence.sourceCoverage.reasons || []).join("; ") || "some requested code could not be inspected") + ". Review the cited limitation before installing; this is not itself evidence of malware." });
  }
  if (evidence.dependencyAudit) {
    const deps = evidence.dependencyAudit;
    for (const dep of deps.flagged || []) {
      for (const vulnerability of dep.vulnerabilities || []) {
        findings.push({ severity: "high", category: "known-vulnerability", file: "package.json",
          snippet: clip(`${dep.name}@${dep.version}: ${vulnerability.id}`),
          rationale: "A requested direct-dependency check found a published vulnerability." });
      }
    }
    if (deps.complete === false || deps.error) {
      findings.push({ severity: "medium", category: "incomplete-dependency-scan", file: "package.json",
        snippet: clip(deps.error || "Some direct dependencies could not be resolved to exact registry versions."),
        rationale: "The requested dependency check did not cover every declared direct dependency." });
    }
  }
  const verdict = decideVerdict(findings, evidence);
  const grading = gradeEvidence(findings, evidence);
  const riskBands = computeRiskBands(findings);
  return {
    schemaVersion: 1,
    verdict,
    grade: grading.grade,
    score: grading.score,
    parameters: grading.parameters,
    summary: summarizeVerdict(verdict, findings),
    packageName: evidence.packageName || null,
    riskBands,
    findings: findings.sort(compareFindings)
  };
}

module.exports = {
  auditEvidence,
  renderMarkdown,
  normalizeEvidence,
  gradeEvidence,
  letterGrade,
  // Exported for the MCP adapter, which re-folds the verdict after dropping
  // package-evidence-completeness findings that don't apply to a manifest.
  decideVerdict,
  VERDICT_ORDER,
  // Exported for the self-scan regression tests.
  isVerifiedSelfScan,
  SELF_CANONICAL,
  // Exported for the risk-band summary regression tests.
  computeRiskBands
};
