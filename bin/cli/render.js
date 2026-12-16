"use strict";

// Markdown renderers for CLI results. Every string that originates from a
// scanned package or server is attacker-controlled, so it passes through
// sanitizeForTerminal before reaching a terminal.

const { renderMarkdown } = require("../../src/auditor");
const { sanitizeForTerminal } = require("../../src/lockfile");

// Every string in the manifest is attacker-controlled (a hostile server names
// its own tools) — strip control bytes before it reaches a terminal.
function renderMcpMarkdown(result) {
  const lines = [];

  if (result.packageScan) {
    lines.push(
      `Package scan: **${result.packageScan.decision.toUpperCase()}** — \`${sanitizeForTerminal(result.packageScan.reference)}\``
    );
  }
  if (result.halted) {
    lines.push(
      "",
      "Enumeration halted: the package scan says **BLOCK**. Pass --force to connect anyway (not recommended)."
    );
    return lines.join("\n");
  }

  const manifest = result.manifest;
  lines.push(
    `Server: **${sanitizeForTerminal(manifest.server.name || "(unnamed)")}** v${sanitizeForTerminal(manifest.server.version || "?")}`,
    `Transport: ${manifest.transport} — \`${sanitizeForTerminal(manifest.target)}\``,
    `Protocol: ${sanitizeForTerminal(manifest.protocolVersion || "unknown")}`,
    "",
    `Tools (${manifest.tools.length}):`
  );
  for (const tool of manifest.tools) {
    const params = tool.inputSchema && tool.inputSchema.properties
      ? Object.keys(tool.inputSchema.properties).join(", ")
      : "";
    lines.push(
      `- \`${sanitizeForTerminal(tool.name)}\`${params ? ` (${sanitizeForTerminal(params)})` : ""} — ${sanitizeForTerminal(tool.description || "(no description)")}`
    );
  }
  for (const warning of manifest.diagnostics.warnings || []) {
    lines.push(`> warning: ${sanitizeForTerminal(warning)}`);
  }

  if (result.manifestAudit) {
    lines.push("", `Manifest verdict: **${result.verdict.toUpperCase()}**`);
    const visible = result.manifestAudit.findings.filter((f) => f.severity !== "info");
    for (const finding of visible) {
      lines.push(
        `- [${finding.severity.toUpperCase()}] ${sanitizeForTerminal(finding.category)} in \`${sanitizeForTerminal(finding.file)}\`: ${sanitizeForTerminal(finding.rationale)}`
      );
    }
    if (visible.length === 0) {
      lines.push("- no findings in the tool manifest");
    }
  }

  if (result.pin) {
    lines.push(
      "",
      `Pinned: \`${sanitizeForTerminal(result.pin.record.name)}@${sanitizeForTerminal(result.pin.record.version)}\` (${result.pin.record.manifest.tools.length} tool fingerprints) → \`${sanitizeForTerminal(result.pin.lockPath)}\``
    );
  }

  if (result.recheck) {
    const rc = result.recheck;
    lines.push("");
    if (rc.status === "no-baseline") {
      lines.push("Recheck: **no baseline** — this server was never pinned. Run with --pin to approve the current manifest.");
    } else {
      lines.push(`Recheck vs. baseline (pinned ${sanitizeForTerminal(rc.baseline.decided_at || "?")}):`);
      lines.push(`- verdict: ${sanitizeForTerminal(rc.baseline.verdict || "unknown")} → ${sanitizeForTerminal(result.verdict)} (**${rc.verdictDrift}**)`);
      if (rc.manifestDrift) {
        if (rc.manifestDrift.drifted) {
          const parts = [];
          if (rc.manifestDrift.added.length) parts.push(`added: ${rc.manifestDrift.added.map(sanitizeForTerminal).join(", ")}`);
          if (rc.manifestDrift.removed.length) parts.push(`removed: ${rc.manifestDrift.removed.map(sanitizeForTerminal).join(", ")}`);
          if (rc.manifestDrift.changed.length) parts.push(`changed: ${rc.manifestDrift.changed.map(sanitizeForTerminal).join(", ")}`);
          lines.push(`- manifest DRIFTED since approval — ${parts.join("; ")}. Re-review and --pin to re-approve.`);
        } else {
          lines.push("- manifest matches the approved fingerprints");
        }
      } else {
        lines.push("- no manifest fingerprints in the baseline (pinned by an older pkgxray) — --pin to upgrade the record");
      }
      if (rc.versionChanged) {
        lines.push(`- server version changed: ${sanitizeForTerminal(rc.baseline.version)} → ${sanitizeForTerminal(result.manifest.server.version || "?")}`);
      }
    }
  }
  return lines.join("\n");
}

function renderCanaryMarkdown(staged, behavioral) {
  const lines = [
    `Canary sandbox — behavioral verdict: **${behavioral.verdict.toUpperCase()}**`,
    `Reference: \`${sanitizeForTerminal(staged.reference)}\``,
    `Isolation: ${sanitizeForTerminal(behavioral.isolation)}  ·  run ${sanitizeForTerminal(behavioral.runId)}`,
    `Phases detonated: install${behavioral.executed && behavioral.executed.importPhase && behavioral.executed.importPhase.attempted ? " + import" : " only"}`,
    ""
  ];

  // The single most important framing: this tool CONFIRMS malice, it cannot
  // CLEAR a package. A quiet run is not a safe package.
  if (behavioral.verdict === "not-observed") {
    lines.push(
      "> No malicious behavior was OBSERVED in this run. This does NOT clear the package:",
      "> sandbox-aware malware can stay dormant when it detects analysis, a proxy, a",
      "> throwaway HOME, or a missing C2 server, and activate only on a real developer's",
      "> machine. Treat a quiet canary as 'nothing caught', never as 'proven safe' — the",
      "> static scan below is still authoritative.",
      ""
    );
  }

  if (behavioral.findings.length > 0) {
    lines.push("Observed behavior:");
    for (const f of behavioral.findings) {
      lines.push(`- **${f.severity.toUpperCase()} ${sanitizeForTerminal(f.category)}** — ${sanitizeForTerminal(f.rationale)}`);
    }
    lines.push("");
  }

  if (behavioral.egress && behavioral.egress.length > 0) {
    lines.push("Captured egress (not forwarded):");
    for (const hit of behavioral.egress.slice(0, 15)) {
      const leaked = hit.tokensSeen && hit.tokensSeen.length > 0 ? "  ⚠ CANARY TOKEN LEAKED" : "";
      lines.push(`- ${sanitizeForTerminal(hit.transport)} ${sanitizeForTerminal(hit.method)} ${sanitizeForTerminal(hit.host)}${leaked}`);
    }
    lines.push("");
  } else {
    lines.push("Captured egress: none.", "");
  }

  lines.push(`Limits: ${sanitizeForTerminal(behavioral.limits)}`, "");
  lines.push("--- Static scan (authoritative) ---", "");
  lines.push(renderGuardMarkdown(staged));
  return lines.join("\n");
}

function renderGuardMarkdown(result) {
  const lines = [
    `Outcome: **${result.outcome || (result.decision === "review" ? "Pending decision" : result.decision === "allow" ? "SAFE" : "UNSAFE")}**`,
    `Reference: \`${sanitizeForTerminal(result.reference)}\``,
    `Quarantine: \`${sanitizeForTerminal(result.quarantinePath)}\``,
    ""
  ];

  if (result.review) {
    lines.push(result.review.choice ? `REVIEW: ${result.review.choice} remembered for this developer.` : result.review.eligible
      ? `REVIEW: inspect the evidence below, then choose Proceed or Decline. Review ID: ${result.review.id}. Use --review-id <id> --review-choice Proceed (or Decline).`
      : 'REVIEW: required checks are incomplete; resolve them before use or promotion.', '');
  }
  lines.push(...require("../../src/review-plan").renderReviewPlan(result.reviewPlan));
  if (result.assessment) {
    const checks = result.assessment.checks;
    lines.push(`Checks: source ${checks.source}; vulnerabilities ${checks.vulnerabilities}; direct dependencies ${checks.directDependencies}${checks.wheelRecord ? `; wheel RECORD ${sanitizeForTerminal(checks.wheelRecord)}` : ""}.`,
      "A passing verdict means no blocking findings within these checks; it is not proof of harmlessness.", "");
  }

  if (result.sourceCoverage) {
    const c = result.sourceCoverage;
    lines.push(`Source coverage: ${c.complete ? "complete" : "incomplete"}; ${c.scannedFiles} files read, ${c.skippedFiles} skipped, ${c.truncatedFiles} truncated.`,
      `Behavioral scope: ${sanitizeForTerminal(c.behavioralScope || "unspecified")}.`, "");
  }

  if (result.promotedPath) {
    lines.push(`Promoted to: \`${sanitizeForTerminal(result.promotedPath)}\``, "");
  }

  if (result.dependencyAudit) {
    const da = result.dependencyAudit;
    if (da.error) {
      lines.push(`Dependency scan: could not run (${sanitizeForTerminal(da.error)})`, "");
    } else if (da.flagged && da.flagged.length > 0) {
      lines.push(`Dependency scan: **${da.flagged.length} of ${da.scanned} direct dependencies have known vulnerabilities**`);
      for (const dep of da.flagged.slice(0, 25)) {
        const ids = dep.vulnerabilities.map((v) => sanitizeForTerminal(v.id)).join(", ");
        lines.push(`- \`${sanitizeForTerminal(dep.name)}@${sanitizeForTerminal(dep.range)}\` — ${ids}`);
      }
      if (da.note) lines.push(`  _${sanitizeForTerminal(da.note)}_`);
      lines.push("");
    } else {
      lines.push(da.complete === false
        ? `Dependency scan: incomplete; ${(da.unresolved || []).length} direct dependencies remain unvetted.`
        : `Dependency scan: ${da.scanned} direct dependencies, none with known OSV vulnerabilities.`);
      if (da.note) lines.push(`  _${sanitizeForTerminal(da.note)}_`);
      lines.push("");
    }
  }

  lines.push(renderMarkdown(result.report));
  return lines.join("\n");
}

module.exports = { renderMcpMarkdown, renderCanaryMarkdown, renderGuardMarkdown };
