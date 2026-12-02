"use strict";

// pkgxray 1.3 automatic resolution
//
// Static REVIEW is an internal escalation state here, never the result exposed
// by this pipeline. A review is routed through a qualified sandbox and then a
// deterministic policy returns ALLOW or DENY. Quiet execution never clears a
// review automatically. Only explicit, exact-artifact owner risk acceptance
// may authorize a reviewed artifact after complete static and sandbox checks.

const fs = require("node:fs");
const path = require("node:path");
const { runCanarySandbox } = require("./sandbox");
const { DEFAULT_SCENARIO_VERSION } = require("./remote-sandbox-client");

const INSTALL_HOOKS = Object.freeze(["preinstall", "install", "postinstall"]);

function staticDecisionOf(result) {
  // Use the unmodified evidence verdict when available. A pinned allow is an
  // authorization decision, not evidence that the bytes became safe, and must
  // not bypass the sandbox escalation that the original REVIEW/BLOCK required.
  // The guard decision also carries scan-completeness and effective-policy
  // floors, so combine both inputs conservatively instead of letting a raw
  // SAFE erase a failed CVE/source check or a strict-policy block.
  const values = [result?.assessment?.rawVerdict, result?.decision].filter(Boolean);
  if (values.some(value => value === "block" || value === "deny")) return "deny";
  if (values.some(value => value === "review")) return "review";
  if (values.length && values.every(value => value === "safe" || value === "allow")) return "allow";
  return "review";
}

function activeRiskCategories(result) {
  const findings = result?.report?.findings || [];
  return [...new Set(findings
    .filter(finding => finding && finding.muted !== true && ["medium", "high"].includes(finding.severity))
    .map(finding => finding.category)
    .filter(Boolean))].sort();
}

function lifecycleHooksFor(stagedPath) {
  try {
    const pkg = JSON.parse(fs.readFileSync(path.join(stagedPath, "package.json"), "utf8"));
    const scripts = pkg && typeof pkg.scripts === "object" ? pkg.scripts : {};
    return INSTALL_HOOKS.filter(hook => typeof scripts[hook] === "string" && scripts[hook].trim());
  } catch {
    return [];
  }
}

function outcomeCompleted(outcome) {
  return Boolean(outcome) && outcome.timedOut !== true && outcome.exitCode === 0;
}

function remoteEvidenceComplete(behavioral, expected = {}) {
  if (expected.backend === "local-container") {
    const evidence = behavioral?.localEvidence;
    return evidence?.artifactSha256 === expected.artifactSha256 &&
      evidence?.scannerBuildId === expected.scannerBuildId &&
      evidence?.policySha256 === expected.policySha256 &&
      evidence?.scenarioVersion === expected.scenarioVersion &&
      /^sha256:[a-f0-9]{64}$/.test(evidence?.sandboxImage || "");
  }
  if (expected.backend !== "cloudflare-sandbox") return true;
  const evidence = behavioral?.remoteEvidence;
  return evidence?.authenticated === true &&
    evidence.artifactSha256 === expected.artifactSha256 &&
    evidence.scannerBuildId === expected.scannerBuildId &&
    evidence.policySha256 === expected.policySha256 &&
    evidence.scenarioVersion === expected.scenarioVersion &&
    typeof evidence.sandboxImage === "string" && evidence.sandboxImage.length > 0;
}

function sandboxCoverage(behavioral, stagedPath, expected = {}) {
  const hooks = lifecycleHooksFor(stagedPath);
  const ran = Array.isArray(behavioral?.executed?.ran) ? behavioral.executed.ran : [];
  const byHook = new Map(ran.map(outcome => [outcome.hook, outcome]));
  const install = hooks.length > 0 && hooks.every(hook => outcomeCompleted(byHook.get(hook)));
  const imported = behavioral?.executed?.importPhase;
  const importSurface = Boolean(imported?.attempted) && outcomeCompleted(imported);
  const isolation = (["sandbox-exec", "bwrap+netns", "remote-vm"].includes(behavioral?.isolation) ||
    (expected.backend === "local-container" && behavioral?.isolation === "local-container")) &&
    behavioral?.netConfined === true && behavioral?.resourceLimited === true;
  const evidenceBinding = remoteEvidenceComplete(behavioral, expected);
  const findings = behavioral?.findings;
  const validEvidence = ["block", "review", "not-observed"].includes(behavioral?.verdict) &&
    Array.isArray(findings) && findings.every(finding => finding &&
      ["info", "low", "medium", "high"].includes(finding.severity) && typeof finding.category === "string");
  const monitoring = validEvidence &&
    !findings.some(finding => finding.category === "behavioral-monitor-unavailable") &&
    (!["cloudflare-sandbox", "local-container"].includes(expected.backend) ||
      (behavioral?.monitoring?.syscallTrace === true && behavioral?.monitoring?.truncated === false));
  return {
    isolation,
    install,
    import: importSurface,
    evidenceBinding,
    monitoring,
    validEvidence,
    complete: isolation && install && importSurface && evidenceBinding && monitoring,
    lifecycleHooks: hooks,
    completedLifecycleHooks: hooks.filter(hook => outcomeCompleted(byHook.get(hook)))
  };
}

function staticCoverageComplete(result) {
  const checks = result?.assessment?.checks || {};
  return result?.sourceCoverage?.complete === true &&
    checks.source === "completed" &&
    checks.vulnerabilities === "completed" &&
    repositoryCoverage(result).complete === true &&
    Boolean(result?.resolved?.sha256);
}

function repositoryCoverage(result) {
  const provenanceStatus = result?.provenanceAttestation?.verification?.status ||
    result?.assessment?.checks?.provenance || "not-requested";
  if (provenanceStatus === "verified") {
    return { complete: true, basis: "verified-provenance", provenanceStatus };
  }

  const declared = Boolean(result?.resolved?.npmMetadata?.repository || result?.githubMetadata?.html_url);
  if (!declared) {
    return { complete: false, basis: "repository-not-declared", provenanceStatus };
  }
  if (result?.githubMetadata?.found !== true) {
    return { complete: false, basis: "repository-unavailable", provenanceStatus };
  }
  if (result?.npmVsGithubDiff?.compared !== true) {
    return { complete: false, basis: "artifact-source-comparison-incomplete", provenanceStatus };
  }
  return { complete: true, basis: "artifact-source-compared", provenanceStatus };
}

function evidenceCoverage(result) {
  const checks = result?.assessment?.checks || {};
  const repository = repositoryCoverage(result);
  return {
    source: result?.sourceCoverage?.complete === true && checks.source === "completed",
    vulnerabilities: checks.vulnerabilities === "completed",
    repository,
    artifactIdentity: Boolean(result?.resolved?.sha256),
    complete: staticCoverageComplete(result)
  };
}

function terminal(result, decision, code, resolution) {
  const assessmentDecision = resolution.assessmentDecision || decision;
  return {
    ...result,
    schemaVersion: 1,
    staticDecision: staticDecisionOf(result),
    decision,
    assessmentDecision,
    resolutionState: "resolved",
    automaticResolution: {
      schemaVersion: 1,
      mode: "automatic",
      code,
      artifactSha256: result?.resolved?.sha256 || null,
      riskCategories: activeRiskCategories(result),
      evidenceCoverage: evidenceCoverage(result),
      ...resolution,
      assessmentDecision,
      terminalDecision: decision
    }
  };
}

function explicitRiskAcceptance(result) {
  const accepted = result?.report?.configEffects?.allowlisted;
  if (!accepted || typeof accepted.reason !== "string" || !accepted.reason.trim()) return null;
  return {
    basis: "pinned-risk-acceptance",
    package: accepted.pkg,
    artifactSha256: result?.resolved?.sha256 || null,
    reason: accepted.reason.trim(),
    expires: accepted.expires || null,
    suppressedFindings: accepted.suppressedFindings || 0
  };
}

function directResolution(result) {
  const staticDecision = staticDecisionOf(result);
  if (staticDecision === "allow") {
    return terminal(result, "allow", "static-allow", {
      sandbox: { attempted: false, status: "not-required" }
    });
  }
  if (staticDecision === "deny") {
    return terminal(result, "deny", "static-deny", {
      sandbox: { attempted: false, status: "not-required" }
    });
  }
  return null;
}

async function resolveGuardResult(result, options = {}) {
  const direct = directResolution(result);
  if (direct) return direct;

  const acceptedRisk = explicitRiskAcceptance(result);

  const sandboxBase = { backend: options.backend || "local-os", attempted: false };
  if (!result?.stagedPath) {
    return terminal(result, "deny", "sandbox-artifact-unavailable", {
      sandbox: { ...sandboxBase, status: "unavailable" }
    });
  }
  if (options.allowExecution !== true) {
    return terminal(result, "deny", "sandbox-execution-not-authorized", {
      sandbox: { ...sandboxBase, status: "not-authorized" }
    });
  }

  const runSandbox = options.runSandbox || runCanarySandbox;
  let behavioral;
  try {
    behavioral = await runSandbox({
      stagedPath: result.stagedPath,
      archivePath: `${result.stagedPath}.tgz`,
      artifactSha256: result?.resolved?.sha256 || null,
      scannerBuildId: result?.assessment?.engine?.buildId || null,
      policySha256: result?.assessment?.policySha256 || null,
      scenarioVersion: options.scenarioVersion || DEFAULT_SCENARIO_VERSION,
      allowExecution: true,
      timeoutMs: options.timeoutMs,
      keepSandbox: options.keepSandbox,
      requireSandbox: true,
      tlsMitm: options.tlsMitm,
      importPhase: true
    });
  } catch (error) {
    return terminal(result, "deny", "sandbox-failed", {
      sandbox: {
        ...sandboxBase,
        attempted: true,
        status: "failed",
        error: String(error && error.message || error)
      }
    });
  }

  const binding = {
    backend: options.backend || "local-os",
    artifactSha256: result?.resolved?.sha256 || null,
    scannerBuildId: result?.assessment?.engine?.buildId || null,
    policySha256: result?.assessment?.policySha256 || null,
    scenarioVersion: options.scenarioVersion || DEFAULT_SCENARIO_VERSION
  };
  const coverage = sandboxCoverage(behavioral, result.stagedPath, binding);
  const sandbox = {
    ...sandboxBase,
    attempted: true,
    status: "completed",
    coverage,
    behavioral
  };

  let assessmentCode;
  const hardBehavior = behavioral?.verdict === "block" ||
    (Array.isArray(behavioral?.findings) && behavioral.findings.some(finding => finding?.severity === "high"));
  if (hardBehavior) {
    assessmentCode = "sandbox-confirmed-malicious-behavior";
  } else if (behavioral?.verdict === "review") {
    assessmentCode = "sandbox-observed-undeclared-behavior";
  } else {
    assessmentCode = coverage.complete ? "unresolved-static-risk" : "sandbox-coverage-incomplete";
  }

  // The owner remains in control. A reviewed, exact-artifact allow entry with
  // a written reason may authorize use after detonation, even when the security
  // assessment remains DENY. Keep those two facts separate and conspicuous.
  if (acceptedRisk && staticDecisionOf(result) === "review" && !hardBehavior &&
      coverage.complete === true && evidenceCoverage(result).complete === true) {
    return terminal(result, "allow", "risk-accepted-after-sandbox", {
      sandbox,
      assessmentDecision: "deny",
      assessmentCode,
      authorization: acceptedRisk
    });
  }
  return terminal(result, "deny", assessmentCode, { sandbox });
}

module.exports = {
  resolveGuardResult,
  staticDecisionOf,
  activeRiskCategories,
  sandboxCoverage,
  staticCoverageComplete,
  repositoryCoverage,
  evidenceCoverage,
  remoteEvidenceComplete,
  explicitRiskAcceptance
};
