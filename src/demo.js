"use strict";

const { auditEvidence } = require("./auditor");
const examples = require("./demo-evidence.json");

const NEXT_STEPS = {
  safe: "No blocking findings in the supplied evidence. For a real package, check the exact version with guard before installing; SAFE is not proof of harmlessness.",
  review: "Pause installation. Inspect the cited behavior and fill any evidence gaps before deciding whether to trust the package. REVIEW does not mean malware.",
  block: "Do not install or run the package. Choose an alternative or investigate the cited high-severity evidence."
};
const SCAN_EXIT_CODES = { safe: 0, review: 3, block: 2 };

function runDemo() {
  return {
    schemaVersion: 1,
    mode: "demo",
    examples: examples.map(({ id, title, evidence }) => {
      // Source files remain strings: they are parsed by the real static
      // scanner, never written to disk, imported or executed.
      const report = auditEvidence(evidence);
      return { id, title, nextStep: NEXT_STEPS[report.verdict], scanExitCode: SCAN_EXIT_CODES[report.verdict], report };
    })
  };
}

function renderDemoMarkdown(demo) {
  const lines = [
    "pkgxray demo — understand the verdicts",
    "",
    "Three bundled, fictional examples scanned locally. No downloads, installs or sample code execution.",
    "Uses default scanner rules; project configuration is not applied. Live vulnerability and provenance checks are not performed.",
    ""
  ];
  for (const example of demo.examples) {
    const report = example.report;
    lines.push(`**${report.verdict.toUpperCase()} — ${example.title}**`, report.summary);
    for (const finding of report.findings.filter(f => f.severity === "high" || f.severity === "medium").slice(0, 3)) {
      lines.push(`- ${finding.severity.toUpperCase()} ${finding.category} in \`${finding.file}\`: ${finding.rationale}`);
    }
    lines.push(`Next step: ${example.nextStep}`, `Default scan exit code: ${example.scanExitCode}`, "");
  }
  lines.push(
    "Try a real package: pkgxray guard npm:express@4.21.0",
    "See full example reports: pkgxray demo --format json",
    "Demo completion exits 0; the example scan exit codes above describe real scans."
  );
  return lines.join("\n");
}

module.exports = { runDemo, renderDemoMarkdown };
