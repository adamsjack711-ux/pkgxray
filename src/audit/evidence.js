"use strict";

function normalizeEvidence(input) {
  const evidence = input || {};
  return {
    packageName: stringValue(evidence.packageName || evidence.package || evidence.name),
    npmMetadata: evidence.npmMetadata || evidence.NPM_METADATA || evidence.npm || null,
    githubMetadata:
      evidence.githubMetadata || evidence.GITHUB_METADATA || evidence.github || null,
    webPresence: evidence.webPresence || evidence.WEB_PRESENCE || evidence.web || null,
    knownVulnerabilities:
      evidence.knownVulnerabilities || evidence.vulnerabilities || evidence.osvVulnerabilities || [],
    // Set when the CVE lookup itself failed (OSV unreachable / rate-limited /
    // offline). An empty knownVulnerabilities array is ambiguous on its own —
    // this disambiguates "checked, nothing found" from "could not check".
    vulnerabilityScanError: stringValue(evidence.vulnerabilityScanError),
    sourceFiles: normalizeSourceFiles(
      evidence.sourceFiles || evidence.SOURCE_FILES || evidence.files || {}
    ),
    sourceCoverage: evidence.sourceCoverage || null,
    dependencyAudit: evidence.dependencyAudit || null,
    npmVsGithubDiff: evidence.npmVsGithubDiff || null,
    provenanceAttestation: evidence.provenanceAttestation || null,
    // Per-input opt-in for the typosquat heuristic (raw-evidence callers); the
    // CLI/config path enables it via the auditEvidence `options` argument instead.
    typosquat: evidence.typosquat === true,
    // Which registry this package came from. Drives whether the JS-primitive
    // behavioral suite applies (see auditFiles) — a PyPI package's bundled
    // non-Python files are vendored, not its audited execution surface. Defaults
    // to npm so every existing caller behaves exactly as before.
    ecosystem: stringValue(evidence.ecosystem) || "npm"
  };
}

function stringValue(value) {
  return typeof value === "string" ? value : "";
}

function normalizeSourceFiles(sourceFiles) {
  if (Array.isArray(sourceFiles)) {
    return sourceFiles
      .map((file, index) => ({
        path: stringValue(file.path || file.name || `source-${index}`),
        content: stringValue(file.content || file.text || file.source)
      }))
      .filter((file) => file.path || file.content);
  }

  if (sourceFiles && typeof sourceFiles === "object") {
    return Object.entries(sourceFiles).map(([path, content]) => ({
      path,
      content: typeof content === "string" ? content : JSON.stringify(content, null, 2)
    }));
  }

  if (typeof sourceFiles === "string") {
    return [{ path: "SOURCE_FILES", content: sourceFiles }];
  }

  return [];
}

module.exports = { normalizeEvidence };
