"use strict";

const { stripControlBytes } = require("./text");

// SECURITY: every interpolated value in renderMarkdown's output ends up
// in either a CLI terminal or an MCP `text content` block (which an MCP
// host typically pipes to a terminal too). Anything that came from the
// caller — packageName, finding.file, band.examples paths — must have C0
// and C1 control bytes scrubbed first, or a malicious package can stuff
// `\x1b[2K\x1b[A` into a name and rewrite the previous line of output.
// `finding.snippet` is already scrubbed by `clip()` upstream; the OTHER
// fields used to slip through untouched.
function safe(value) {
  if (value === null || value === undefined) return "";
  return stripControlBytes(value);
}

function renderMarkdown(report) {
  const lines = [
    `Verdict: **${report.verdict.toUpperCase()}**`,
    `Grade: **${report.grade}** (${report.score}/100)`,
    "",
    safe(report.summary),
    ""
  ];

  if (report.packageName) {
    lines.push(`Package: \`${safe(report.packageName)}\``, "");
  }

  if (report.riskBands && report.riskBands.length > 0) {
    const verb = report.verdict === "block"
      ? "Block because"
      : report.verdict === "review"
        ? "Review because"
        : "Notes";
    lines.push(`${verb}:`);
    for (const band of report.riskBands) {
      const examples = band.examples && band.examples.length > 0
        ? ` (${band.examples.map((e) => `\`${safe(e)}\``).join(", ")}${band.count > band.examples.length ? `, +${band.count - band.examples.length} more` : ""})`
        : "";
      lines.push(`- **${band.severity.toUpperCase()} ${safe(band.label)}** — ${safe(band.rationale)}${examples}`);
    }
    lines.push("");
  }

  lines.push("Parameter grades:");
  for (const [name, parameter] of Object.entries(report.parameters)) {
    lines.push(
      `- \`${name}\`: ${parameter.grade} (${parameter.score}/100, weight ${Math.round(
        parameter.weight * 100
      )}%)`
    );
  }
  lines.push("");

  if (report.findings.length === 0) {
    lines.push("Findings: none.");
    return lines.join("\n");
  }

  lines.push("Findings:");
  for (const finding of report.findings) {
    lines.push(
      `- **${finding.severity.toUpperCase()} - ${safe(finding.category)}** in \`${safe(finding.file)}\`: ${safe(finding.rationale)}`
    );
    lines.push(`  Evidence: \`${safe(finding.snippet)}\``);
  }

  return lines.join("\n");
}

module.exports = { safe, renderMarkdown };
