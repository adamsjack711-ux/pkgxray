"use strict";

// One handler per CLI command. bin/audit.js parses arguments, loads policy
// where the command needs it, and dispatches here. Handlers write results to
// stdout and set process.exitCode: 0 safe/allow, 2 block, 3 review.

const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { auditEvidence, renderMarkdown } = require("../../src/auditor");
const { guardExtension } = require("../../src/quarantine");
const { auditLockfile, renderLockfileMarkdown, sanitizeForTerminal } = require("../../src/lockfile");
const { triageLockfile } = require("../../src/triage");
const { recheckLockfile, renderRecheckText, recheckJson } = require("../../src/recheck");
const { inspectMcpServer } = require("../../src/mcp-audit");
const { pinMcpManifest, recheckMcpManifest } = require("../../src/mcp-pin");
const { runMcpProxy } = require("../../src/mcp-proxy");
const { runCanarySandbox } = require("../../src/sandbox");
const { scanInVm } = require("../../src/vm-scan");
const cfg = require("../../src/config");
const { renderMcpMarkdown, renderCanaryMarkdown, renderGuardMarkdown } = require("./render");

const writeJson = (value) => process.stdout.write(`${JSON.stringify(value, null, 2)}\n`);

// Review choices persist per developer, outside any project.
function localReviewDecisions() {
  const { LocalReviewDecisions } = require("../../src/review");
  return new LocalReviewDecisions(path.join(os.homedir(), ".local", "state", "pkgxray", "reviews.json"));
}

function allowsExecution(options) {
  return options.allowExecution === true || process.env.PKGXRAY_ALLOW_EXECUTION === "1";
}



async function vmSetup() {
  await require("../../services/local-vm/build.cjs").buildVm();
}

async function vmScan(options) {
  const result = await scanInVm(options.reference, { ...options, profile: options.vmProfile, allowExecution: allowsExecution(options) });
  if (options.format === "json") writeJson(result);
  else process.stdout.write(`VM scan: ${result.verdict.toUpperCase()}\n${result.summary}\n` +
    `${result.behavioral.findings.map(f => `${f.severity}: ${f.category}${f.target ? ` — ${sanitizeForTerminal(f.target)}` : ""}`).join("\n")}\n` +
    `Timing: ${JSON.stringify(result.behavioral.timings)}\n`);
  process.exitCode = result.verdict === "block" ? 2 : 3;
}

async function install(options) {
  let result;
  const installer = require("../../src/install");
  try { result = await installer.installProject(options.project, { reviewScope: "local-user", reviewDecisions: localReviewDecisions() }); }
  catch (error) {
    result = { decision: "review", installed: false, error: installer.installationErrorMessage(error) };
    const cleanupIncomplete = installer.cleanupFailureSummary(error);
    if (cleanupIncomplete) result.cleanupIncomplete = cleanupIncomplete;
  }
  if (options.format === "json") writeJson(result);
  else if (result.error) process.stderr.write(`Installation refused: ${result.error}\n`);
  else process.stdout.write(`Installed ${result.installed} approved packages; lifecycle scripts disabled.\nReceipt: ${result.receiptPath}\n${result.backupPath ? `Previous node_modules: ${result.backupPath}\n` : ""}`);
  if (result.cleanupIncomplete && options.format !== "json") {
    const lockHint = result.cleanupIncomplete.lockPath
      ? `If ${result.cleanupIncomplete.lockPath} remains, remove it before the next install.`
      : "Check the project install lock before the next install.";
    process.stderr.write(`Warning: ${result.cleanupIncomplete.message} (${result.cleanupIncomplete.errors.join("; ")}). ${lockHint}\n`);
  }
  process.exitCode = result.decision === "allow" ? 0 : 3;
}

async function guard(options, config) {
  if (!options.reference) {
    throw new Error("guard requires an extension reference");
  }
  if (options.artifact && (!options.artifact.archivePath || !options.artifact.integrity)) throw new Error("--archive and --integrity must be supplied together");
  // Keep the staging tree so the user can inspect / promote it from the
  // printed Quarantine path; non-interactive callers reap it by default.
  let result;
  try {
    result = await guardExtension(options.reference, {
      ...options,
      config,
      jevIncludeSource: true,
      scanErrorPolicy: config.scanErrorPolicy,
      keepStaging: !options.artifact,
      reviewScope: "local-user",
      reviewDecisions: localReviewDecisions()
    });
  } catch (error) {
    // A guard that crashes / times out must not exit to an unclear state.
    // Route it through the config's scan-error policy (fail-closed → review),
    // never a bare crash-to-1-or-silent-safe.
    const verdict = String(options.reference).startsWith("pypi:") ? "review" : cfg.verdictForScanError(config);
    process.stderr.write(`pkgxray: guard failed to complete (${error.message}); treating as ${verdict}\n`);
    // Under --format json, a JSON consumer must still receive a parseable
    // verdict on stdout — otherwise the degraded review is indistinguishable
    // from a silent crash (empty stdout), which is exactly what batch scanners
    // record as a "scan error". Emit a minimal, schema-tagged object.
    if (options.format === "json") {
      writeJson({ schemaVersion: 1, decision: verdict, reference: options.reference, scanError: error.message });
    }
    process.exitCode = cfg.exitCodeForVerdict(verdict, config);
    return;
  }

  const adjusted = result.report;
  const finalVerdict = result.allowed ? "allow" : result.outcome === "UNSAFE" ? "block" : result.decision;


  if (options.format === "json") {
    writeJson(options.receiptOnly ? { ...result, sourceFiles: undefined } : result);
  } else {
    const lines = [renderGuardMarkdown(result), ...cfg.renderConfigEffects(adjusted.configEffects)];
    if (result.jevReview) lines.push(require("../../src/jev-review").renderJevReview(result.jevReview));
    process.stdout.write(`${lines.join("\n")}\n`);
  }
  process.exitCode = cfg.exitCodeForVerdict(finalVerdict, config);
}

async function canary(options, config) {
  if (!options.reference) {
    throw new Error("canary requires a package reference");
  }
  process.stderr.write(
    "pkgxray: WARNING — the canary sandbox EXECUTES this package's install lifecycle scripts " +
      "(in a throwaway HOME seeded with decoy credentials, behind a capture proxy that never forwards egress).\n"
  );
  if (!allowsExecution(options)) {
    throw new Error(
      "canary requires explicit opt-in: pass --yes-run-untrusted-code or set PKGXRAY_ALLOW_EXECUTION=1"
    );
  }
  // Stage the package WITHOUT executing it (guard's normal quarantine). Force
  // staging even when OSV would flag it — the canary is about behavior — by
  // skipping the vuln precheck that otherwise short-circuits the download.
  const staged = await guardExtension(options.reference, {
    ...options,
    config,
    scanErrorPolicy: config.scanErrorPolicy,
    keepStaging: true,
    vulnerabilityCheck: false
  });
  if (!staged.stagedPath) {
    throw new Error("could not stage the package for the canary sandbox");
  }
  const behavioral = await runCanarySandbox({
    stagedPath: staged.stagedPath,
    allowExecution: true,
    timeoutMs: options.timeoutMs,
    keepSandbox: options.keepSandbox,
    requireSandbox: options.requireSandbox,
    tlsMitm: options.tlsMitm,
    importPhase: options.importPhase
  });
  if (options.format === "json") {
    writeJson({ static: staged.report, behavioral });
  } else {
    process.stdout.write(`${renderCanaryMarkdown(staged, behavioral)}\n`);
  }
  const worst =
    behavioral.verdict === "block" || staged.decision === "block"
      ? "block"
      : behavioral.verdict === "review" || staged.decision === "review"
        ? "review"
        : "safe";
  process.exitCode = worst === "block" ? 2 : worst === "review" ? 3 : 0;
}

async function mcp(options, config) {
  if (!options.mcpTarget) {
    throw new Error("mcp requires a target: an https:// URL or a stdio command");
  }
  // The caveat, said out loud every time it applies: enumerating a stdio
  // server runs it. A prior package scan is the safe order.
  if (options.mcpTarget.command && !options.packageRef) {
    process.stderr.write(
      "pkgxray: note — enumerating a stdio MCP server SPAWNS it. No package scan was requested; pass --package <ref> to statically vet the server first.\n"
    );
  } else if (options.packageScan === false) {
    process.stderr.write(
      "pkgxray: note — package scan skipped (--no-package-scan); connecting to an unvetted server.\n"
    );
  }
  if (options.pin && options.recheck) {
    throw new Error("--pin and --recheck are mutually exclusive (pin re-approves, recheck compares)");
  }
  const result = await inspectMcpServer(options.mcpTarget, { ...options, config });

  if (!result.halted && options.pin) {
    result.pin = await pinMcpManifest({ manifest: result.manifest, verdict: result.verdict, lockPath: options.lockPath });
  }
  if (!result.halted && options.recheck) {
    result.recheck = await recheckMcpManifest({ manifest: result.manifest, verdict: result.verdict, lockPath: options.lockPath, write: options.write });
  }

  if (options.format === "json") {
    writeJson(result);
  } else {
    process.stdout.write(`${renderMcpMarkdown(result)}\n`);
  }
  // recheck gates on what is NEW vs. the baseline (recheck's rule); the
  // plain audit and pin gate on the absolute verdict.
  process.exitCode = result.recheck
    ? result.recheck.exitCode
    : result.verdict === "block" ? 2 : result.verdict === "review" ? 3 : 0;
}

async function mcpProxy(options) {
  if (!options.mcpTarget) {
    throw new Error("mcp-proxy requires the real server's command line, e.g. pkgxray mcp-proxy -- npx some-mcp-server");
  }
  // Long-running: lives as long as the agent session. Exit code mirrors the
  // wrapped server so the host sees the server's own failures.
  const { code } = await runMcpProxy(options.mcpTarget, options);
  process.exitCode = code;
}

async function triage(options) {
  if (!options.lockfilePath) {
    throw new Error("triage requires a lockfile path (package-lock.json | yarn.lock | pnpm-lock.yaml | package.json)");
  }
  try {
    // Exit 0 when triage completes (or auto-mode runs) — the user has
    // exercised judgment, so a blocked count isn't an error here. The result
    // is not printed beyond the in-loop output.
    await triageLockfile(options.lockfilePath, options);
    process.exitCode = 0;
  } catch (error) {
    if (error && error.code === "ENOTTY") {
      process.exitCode = 1;
      return;
    }
    throw error;
  }
}

async function recheck(options, config) {
  if (!options.lockfilePath) {
    throw new Error("recheck requires a lockfile path (package-lock.json | yarn.lock | pnpm-lock.yaml | package.json)");
  }
  const result = await recheckLockfile(options.lockfilePath, { ...options, config });
  if (options.format === "json") {
    writeJson(recheckJson(result));
  } else {
    process.stdout.write(`${renderRecheckText(result, { verbose: options.verbose })}\n`);
  }
  // Exit code reflects the worst *regression*, never the worst absolute
  // verdict — a still-block dep that was already block is not a new exposure.
  process.exitCode = result.exitCode;
}

async function lockfileAudit(options, config) {
  if (!options.lockfilePath) {
    throw new Error("audit requires a lockfile path (package-lock.json | yarn.lock | pnpm-lock.yaml | package.json)");
  }
  const result = await auditLockfile(options.lockfilePath, { ...options, config });
  if (options.format === "json") {
    writeJson(result);
  } else {
    process.stdout.write(`${renderLockfileMarkdown(result)}\n`);
  }
  // Deep scans apply the loaded policy per dependency (mutes, pinned allows,
  // scan-error policy); the shallow OSV pass has no artifact bytes to bind.
  // worstDecision uses {block, review, allow/safe}; exitCodeForVerdict ranks
  // allow/safe as 0.
  process.exitCode = cfg.exitCodeForVerdict(result.worstDecision, config);
}

// `pkgxray [--file evidence.json]`: render a verdict for supplied evidence.
async function evidenceAudit(options, config) {
  const raw = (options.file ? fs.readFileSync(options.file, "utf8") : fs.readFileSync(0, "utf8")).trim();
  if (!raw) {
    throw new Error("No evidence JSON provided");
  }

  let evidence;
  try {
    evidence = JSON.parse(raw);
  } catch (error) {
    // Unparseable evidence is a scan that could not complete — fail closed
    // (default → review) rather than crash to an unclear state.
    const verdict = cfg.verdictForScanError(config);
    process.stderr.write(`pkgxray: could not parse evidence JSON (${error.message}); treating as ${verdict}\n`);
    process.exitCode = cfg.exitCodeForVerdict(verdict, config);
    return;
  }
  const report = auditEvidence(evidence, { typosquat: options.typosquat });

  // Apply the shared policy: this path has full identity (packageName/version)
  // from the evidence, and an optional sha256 the caller may pass so a pinned
  // allow can match. Mutes always apply.
  const adjusted = cfg.applyConfig(report, {
    config,
    packageName: evidence.packageName,
    version: (evidence.npmMetadata && evidence.npmMetadata.version) || evidence.version || null,
    sha256: evidence.sha256 || (evidence.dist && evidence.dist.sha256) || null,
    evidence
  });
  await require("../../src/jev-integration").integrateJev(evidence, adjusted, { ...options, jevIncludeSource: true });
  const finalVerdict = cfg.guardDecision(adjusted, {
    policy: config.policy, config, sourceCoverage: evidence.sourceCoverage,
    dependencyAudit: evidence.dependencyAudit, vulnerabilityScanError: evidence.vulnerabilityScanError
  });


  if (options.format === "json") {
    writeJson(adjusted);
  } else {
    const lines = [renderMarkdown(adjusted), ...cfg.renderConfigEffects(adjusted.configEffects)];
    if (adjusted.jevReview) lines.push(require("../../src/jev-review").renderJevReview(adjusted.jevReview));
    process.stdout.write(`${lines.join("\n")}\n`);
  }

  process.exitCode = cfg.exitCodeForVerdict(finalVerdict, config);
}

// Commands that need no project policy run before it loads.
const UNCONFIGURED_COMMANDS = new Map([
  ["vm-setup", vmSetup],
  ["vm-scan", vmScan]
]);

// Commands that run with the loaded policy, keyed by options.command.
const CONFIGURED_COMMANDS = new Map([
  ["install", install],
  ["guard", guard],
  ["canary", canary],
  ["mcp", mcp],
  ["mcpProxy", mcpProxy],
  ["triage", triage],
  ["recheck", recheck],
  ["auditLockfile", lockfileAudit],
  ["audit", evidenceAudit]
]);

module.exports = { UNCONFIGURED_COMMANDS, CONFIGURED_COMMANDS };
