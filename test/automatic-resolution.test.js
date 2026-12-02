"use strict";

const assert = require("node:assert/strict");
const test = require("node:test");
const fs = require("node:fs/promises");
const os = require("node:os");
const path = require("node:path");
const { resolveGuardResult } = require("../src/automatic-resolution");
const { parseArgs } = require("../bin/audit");

async function fixture(categories = ["install-hook"], overrides = {}) {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "pkgxray-resolution-"));
  await fs.writeFile(path.join(root, "package.json"), JSON.stringify({
    name: "fixture", version: "1.0.0", main: "index.js",
    scripts: { postinstall: "node install.js" }
  }));
  const result = {
    schemaVersion: 1,
    decision: "review",
    reference: "npm:fixture@1.0.0",
    stagedPath: root,
    resolved: { packageName: "fixture", version: "1.0.0", sha256: "a".repeat(64) },
    sourceCoverage: { complete: true },
    assessment: {
      checks: { source: "completed", vulnerabilities: "completed" },
      authorization: { mandatoryHoldReasons: [] }
    },
    githubMetadata: { found: true, html_url: "https://github.com/example/fixture" },
    npmVsGithubDiff: { compared: true, changed: [], added: [], removed: [] },
    report: { verdict: "review", findings: categories.map(category => ({ category, severity: "medium" })) },
    ...overrides
  };
  return { root, result };
}

function quietBehavior(overrides = {}) {
  return {
    isolation: "remote-vm",
    netConfined: true,
    resourceLimited: true,
    verdict: "not-observed",
    findings: [],
    executed: {
      ran: [{ hook: "postinstall", exitCode: 0, timedOut: false }],
      importPhase: { attempted: true, exitCode: 0, timedOut: false }
    },
    ...overrides
  };
}

test("1.3 resolver returns terminal allow for a static allow without executing", async () => {
  let executed = false;
  const out = await resolveGuardResult({ decision: "allow", resolved: { sha256: "a".repeat(64) }, report: { findings: [] } }, {
    runSandbox: async () => { executed = true; }
  });
  assert.equal(out.decision, "allow");
  assert.equal(out.resolutionState, "resolved");
  assert.equal(out.automaticResolution.code, "static-allow");
  assert.equal(executed, false);
});

test("1.3 resolver maps a static block to terminal deny without executing", async () => {
  let executed = false;
  const out = await resolveGuardResult({ decision: "block", report: { findings: [] } }, {
    runSandbox: async () => { executed = true; }
  });
  assert.equal(out.decision, "deny");
  assert.equal(out.automaticResolution.code, "static-deny");
  assert.equal(executed, false);
});

test("1.3 resolver preserves guard completeness and policy floors over a raw safe verdict", async t => {
  const { root, result } = await fixture([]);
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  result.assessment.rawVerdict = "safe";
  result.decision = "review";
  result.assessment.checks.vulnerabilities = "failed";
  let executed = false;
  const incomplete = await resolveGuardResult(result, {
    allowExecution: true,
    runSandbox: async () => { executed = true; return quietBehavior(); }
  });
  assert.equal(incomplete.staticDecision, "review");
  assert.equal(incomplete.decision, "deny");
  assert.equal(incomplete.automaticResolution.code, "unresolved-static-risk");
  assert.equal(executed, true, "a guard review must not become a direct static allow");

  result.assessment.rawVerdict = "review";
  result.decision = "block";
  executed = false;
  const strict = await resolveGuardResult(result, {
    allowExecution: true,
    runSandbox: async () => { executed = true; return quietBehavior(); }
  });
  assert.equal(strict.staticDecision, "deny");
  assert.equal(strict.decision, "deny");
  assert.equal(strict.automaticResolution.code, "static-deny");
  assert.equal(executed, false, "an effective-policy block must remain terminal");
});

test("1.3 resolver fails closed when automatic execution is not authorized", async t => {
  const { root, result } = await fixture();
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  let executed = false;
  const out = await resolveGuardResult(result, { runSandbox: async () => { executed = true; } });
  assert.equal(out.decision, "deny");
  assert.equal(out.automaticResolution.code, "sandbox-execution-not-authorized");
  assert.equal(executed, false);
});

test("1.3 resolver denies even a fully covered, quiet install-hook-only package", async t => {
  const { root, result } = await fixture();
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  const out = await resolveGuardResult(result, {
    allowExecution: true,
    backend: "test-remote-vm",
    runSandbox: async () => quietBehavior()
  });
  assert.equal(out.decision, "deny");
  assert.equal(out.staticDecision, "review");
  assert.equal(out.automaticResolution.code, "unresolved-static-risk");
  assert.equal(out.automaticResolution.sandbox.coverage.complete, true);
});

test("1.3 resolver denies quiet execution when a mandatory static gap remains", async t => {
  const { root, result } = await fixture(["install-hook", "flow-analysis-gap"]);
  result.assessment.authorization.mandatoryHoldReasons = ["flow-analysis-gap"];
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  const out = await resolveGuardResult(result, { allowExecution: true, runSandbox: async () => quietBehavior() });
  assert.equal(out.decision, "deny");
  assert.equal(out.automaticResolution.code, "unresolved-static-risk");
});

test("1.3 resolver denies incomplete sandbox coverage and observed behavior", async t => {
  const { root, result } = await fixture();
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  const incomplete = await resolveGuardResult(result, {
    allowExecution: true,
    runSandbox: async () => quietBehavior({ resourceLimited: false })
  });
  assert.equal(incomplete.decision, "deny");
  assert.equal(incomplete.automaticResolution.code, "sandbox-coverage-incomplete");

  const observed = await resolveGuardResult(result, {
    allowExecution: true,
    runSandbox: async () => quietBehavior({ verdict: "block", findings: [{ severity: "high" }] })
  });
  assert.equal(observed.decision, "deny");
  assert.equal(observed.automaticResolution.code, "sandbox-confirmed-malicious-behavior");
});

test("1.3 remote resolver requires authenticated evidence bound to this exact scan", async t => {
  const { root, result } = await fixture();
  result.assessment.engine = { buildId: "b".repeat(64) };
  result.assessment.policySha256 = "c".repeat(64);
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  const out = await resolveGuardResult(result, {
    allowExecution: true,
    backend: "cloudflare-sandbox",
    runSandbox: async () => quietBehavior()
  });
  assert.equal(out.decision, "deny");
  assert.equal(out.automaticResolution.code, "sandbox-coverage-incomplete");
  assert.equal(out.automaticResolution.sandbox.coverage.evidenceBinding, false);
});

test("1.3 keeps pinned review-risk acceptance separate from a deny assessment", async t => {
  const { root, result } = await fixture(["lonely-maintainer"]);
  result.assessment.rawVerdict = "review";
  result.decision = "allow";
  result.report.configEffects = {
    allowlisted: {
      pkg: "fixture@1.0.0",
      reason: "approved for isolated legacy build",
      expires: "2026-12-31",
      suppressedFindings: 1
    }
  };
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  const out = await resolveGuardResult(result, {
    allowExecution: true,
    runSandbox: async () => quietBehavior()
  });
  assert.equal(out.decision, "allow");
  assert.equal(out.assessmentDecision, "deny");
  assert.equal(out.staticDecision, "review");
  assert.equal(out.automaticResolution.code, "risk-accepted-after-sandbox");
  assert.equal(out.automaticResolution.assessmentCode, "unresolved-static-risk");
  assert.equal(out.automaticResolution.authorization.artifactSha256, "a".repeat(64));
});

test("1.3 risk acceptance cannot override a hard static or behavioral block", async t => {
  const { root, result } = await fixture(["credential-access"]);
  result.assessment.rawVerdict = "block";
  result.decision = "allow";
  result.report.configEffects = { allowlisted: {
    pkg: "fixture@1.0.0", reason: "legacy exception", suppressedFindings: 1
  } };
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  let executed = false;
  const out = await resolveGuardResult(result, {
    allowExecution: true,
    runSandbox: async () => { executed = true; return quietBehavior({ verdict: "block", findings: [{ severity: "high" }] }); }
  });
  assert.equal(out.decision, "deny");
  assert.equal(out.assessmentDecision, "deny");
  assert.equal(out.automaticResolution.code, "static-deny");
  assert.equal(executed, false, "hard static evidence should deny without executing hostile code");
});

test("1.3 quiet sandbox cannot compensate for incomplete CVE or repository checks", async t => {
  const { root, result } = await fixture();
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  result.assessment.checks.vulnerabilities = "failed";
  result.githubMetadata = null;
  result.npmVsGithubDiff = null;
  result.report.configEffects = { allowlisted: {
    pkg: "fixture@1.0.0", reason: "accept review risk", suppressedFindings: 1
  } };
  const out = await resolveGuardResult(result, { allowExecution: true, runSandbox: async () => quietBehavior() });
  assert.equal(out.decision, "deny");
  assert.equal(out.automaticResolution.code, "unresolved-static-risk");
  assert.equal(out.automaticResolution.evidenceCoverage.vulnerabilities, false);
  assert.equal(out.automaticResolution.evidenceCoverage.repository.complete, false);
});

test("1.3 does not treat a reasonless allow entry as auditable risk acceptance", async t => {
  const { root, result } = await fixture(["credential-access"]);
  result.assessment.rawVerdict = "block";
  result.decision = "allow";
  result.report.configEffects = { allowlisted: { pkg: "fixture@1.0.0", reason: "", suppressedFindings: 1 } };
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  const out = await resolveGuardResult(result, { allowExecution: true, runSandbox: async () => quietBehavior() });
  assert.equal(out.decision, "deny");
  assert.equal(out.assessmentDecision, "deny");
});

test("resolve is a first-class CLI command with terminal-decision options", () => {
  const options = parseArgs(["resolve", "npm:demo@1.0.0", "--yes-run-untrusted-code", "--timeout", "4000", "--tls-mitm"]);
  assert.equal(options.command, "resolve");
  assert.equal(options.reference, "npm:demo@1.0.0");
  assert.equal(options.allowExecution, true);
  assert.equal(options.timeoutMs, 4000);
  assert.equal(options.tlsMitm, true);
  assert.throws(() => parseArgs(["resolve", "./local-package"]), /exact npm package version/);
  assert.throws(() => parseArgs(["resolve", "npm:demo@latest"]), /exact npm package version/);
});

test("risk acceptance cannot authorize missing, truncated or invalid sandbox evidence", async t => {
  const { root, result } = await fixture();
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  result.assessment.engine = { buildId: "b".repeat(64) };
  result.assessment.policySha256 = "c".repeat(64);
  result.report.configEffects = { allowlisted: { pkg: "fixture@1.0.0", reason: "isolated build" } };
  const valid = quietBehavior({
    monitoring: { syscallTrace: true, truncated: false },
    remoteEvidence: { authenticated: true, artifactSha256: "a".repeat(64),
      scannerBuildId: "b".repeat(64), policySha256: "c".repeat(64),
      scenarioVersion: "npm-install-v2", sandboxImage: "fixture-image" }
  });
  for (const change of [
    { monitoring: undefined },
    { monitoring: { syscallTrace: false, truncated: false } },
    { monitoring: { syscallTrace: true, truncated: true } },
    { verdict: "unknown" },
    { findings: [{ severity: "high", category: "credential-access" }] },
    { findings: [{ severity: "medium", category: "behavioral-monitor-unavailable" }] }
  ]) {
    const out = await resolveGuardResult(result, { allowExecution: true, backend: "cloudflare-sandbox",
      runSandbox: async () => ({ ...valid, ...change }) });
    assert.equal(out.decision, "deny", JSON.stringify(change));
  }
  const out = await resolveGuardResult(result, { allowExecution: true, backend: "cloudflare-sandbox",
    runSandbox: async () => valid });
  assert.equal(out.decision, "allow", "complete evidence still permits explicit risk acceptance");
});

test("local container approval requires matching artifact evidence and complete syscall monitoring", async t => {
  const { root, result } = await fixture();
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  result.assessment.engine = { buildId: "b".repeat(64) };
  result.assessment.policySha256 = "c".repeat(64);
  result.report.configEffects = { allowlisted: { pkg: "fixture@1.0.0", reason: "isolated build" } };
  const valid = quietBehavior({ isolation: "local-container", monitoring: { syscallTrace: true, truncated: false },
    localEvidence: { artifactSha256: "a".repeat(64), scannerBuildId: "b".repeat(64), policySha256: "c".repeat(64),
      scenarioVersion: "npm-install-v2", sandboxImage: `sha256:${"d".repeat(64)}` } });
  for (const change of [{ localEvidence: undefined },
    { localEvidence: { ...valid.localEvidence, artifactSha256: "e".repeat(64) } },
    { monitoring: undefined }, { monitoring: { syscallTrace: true, truncated: true } }]) {
    const out = await resolveGuardResult(result, { allowExecution: true, backend: "local-container",
      runSandbox: async () => ({ ...valid, ...change }) });
    assert.equal(out.decision, "deny");
  }
  const out = await resolveGuardResult(result, { allowExecution: true, backend: "local-container", runSandbox: async () => valid });
  assert.equal(out.decision, "allow");
  delete result.report.configEffects;
  const unaccepted = await resolveGuardResult(result, { allowExecution: true, backend: "local-container", runSandbox: async () => valid });
  assert.equal(unaccepted.decision, "deny", "quiet local execution cannot clear a static review");
});
