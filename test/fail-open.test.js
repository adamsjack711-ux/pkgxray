"use strict";

// Regression tests for paths that reported a pass when a check never ran.
// Each test names the state that used to read as clean.

const assert = require("node:assert/strict");
const fs = require("node:fs/promises");
const fsSync = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");

const { auditLockfile, renderLockfileMarkdown } = require("../src/lockfile");
const { recheckLockfile, renderRecheckText } = require("../src/recheck");
const { inspectMcpServer } = require("../src/mcp-audit");
const { loadConfig } = require("../src/config");
const { run: runAction } = require("../.github/action/run");

const INTEGRITY = "sha512-" + Buffer.alloc(64, 1).toString("base64");

async function npmLock(deps) {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "pkgxray-failopen-"));
  const packages = { "": { name: "demo", version: "1.0.0" } };
  for (const [name, version] of deps) {
    packages[`node_modules/${name}`] = {
      version,
      resolved: `https://registry.npmjs.org/${name}/-/${name}-${version}.tgz`,
      integrity: INTEGRITY
    };
  }
  const file = path.join(dir, "package-lock.json");
  await fs.writeFile(file, JSON.stringify({ lockfileVersion: 3, packages }));
  return file;
}

function guardReturning(byName, calls = []) {
  return async (reference, options) => {
    calls.push({ reference, options });
    const name = reference.replace(/^npm:/, "").replace(/@[^@]+$/, "");
    const { decision, verdict } = byName[name];
    return { reference, decision, report: { verdict, grade: "A", riskBands: [] } };
  };
}

// --- lockfile: vulnerability check off -------------------------------------

test("lockfile: with the vulnerability check off, no dependency is reported SAFE", async () => {
  const lock = await npmLock([["left-pad", "1.3.0"], ["ms", "2.1.3"]]);
  const result = await auditLockfile(lock, { vulnerabilityCheck: false, triageDecisions: false });
  assert.equal(result.worstDecision, "review");
  assert.equal(result.summary.safe, 0);
  assert.equal(result.coverage.uncheckedDependencies, 2);
  for (const r of result.results) {
    assert.equal(r.decision, "review");
    assert.equal(r.vulnerabilityChecked, false);
  }
  assert.match(renderLockfileMarkdown(result), /Vulnerability check: not run for 2 dependencies; they remain REVIEW, not SAFE\./);
});

test("lockfile: a short vulnerability result set leaves the uncovered dependencies REVIEW", async () => {
  const lock = await npmLock([["a", "1.0.0"], ["b", "1.0.0"], ["c", "1.0.0"]]);
  const result = await auditLockfile(lock, { osvResults: [{}, { vulns: [] }], triageDecisions: false });
  const byName = Object.fromEntries(result.results.map((r) => [r.name, r]));
  assert.equal(byName.a.decision, "safe");
  assert.equal(byName.b.decision, "safe");
  assert.equal(byName.c.decision, "review");
  assert.equal(byName.c.vulnerabilityChecked, false);
  assert.equal(result.coverage.uncheckedDependencies, 1);
});

test("lockfile: a full vulnerability answer still clears clean dependencies", async () => {
  const lock = await npmLock([["a", "1.0.0"], ["b", "1.0.0"]]);
  const result = await auditLockfile(lock, { osvResults: [{}, {}], triageDecisions: false });
  assert.equal(result.worstDecision, "safe");
  assert.equal(result.coverage.uncheckedDependencies, 0);
  assert.doesNotMatch(renderLockfileMarkdown(result), /Vulnerability check: not run/);
});

test("lockfile: an explicit human allow stays an operator decision when the check is off", async () => {
  const lock = await npmLock([["pinned", "1.0.0"]]);
  const triageDecisions = new Map([["pinned@1.0.0",
    { name: "pinned", version: "1.0.0", decision: "allow", reason: "", decided_at: "2026-06-22T00:00:00Z" }]]);
  const result = await auditLockfile(lock, { vulnerabilityCheck: false, triageDecisions });
  assert.equal(result.results[0].decision, "safe");
  assert.equal(result.results[0].triaged, true);
});

test("lockfile: a published vulnerability still blocks", async () => {
  const lock = await npmLock([["evil", "1.0.0"]]);
  const result = await auditLockfile(lock, { osvResults: [{ vulns: [{ id: "GHSA-x" }] }], triageDecisions: false });
  assert.equal(result.worstDecision, "block");
});

// --- lockfile deep: the guard decision, not the raw verdict -----------------

test("lockfile deep: a mandatory hold on a SAFE-verdict scan keeps the dependency REVIEW", async () => {
  const lock = await npmLock([["held", "1.0.0"], ["clean", "1.0.0"]]);
  const result = await auditLockfile(lock, {
    osvResults: [{}, {}], deepAll: true, triageDecisions: false,
    deepGuard: guardReturning({ held: { decision: "review", verdict: "safe" }, clean: { decision: "allow", verdict: "safe" } })
  });
  const byName = Object.fromEntries(result.results.map((r) => [r.name, r]));
  assert.equal(byName.held.decision, "review");
  assert.equal(byName.held.deep.verdict, "safe");
  assert.equal(byName.held.deep.decision, "review");
  assert.equal(byName.clean.decision, "safe");
});

test("lockfile deep: a policy BLOCK on a REVIEW-verdict scan blocks the dependency", async () => {
  const lock = await npmLock([["denied", "1.0.0"]]);
  const result = await auditLockfile(lock, {
    osvResults: [{}], deepAll: true, triageDecisions: false,
    deepGuard: guardReturning({ denied: { decision: "block", verdict: "review" } })
  });
  assert.equal(result.results[0].decision, "block");
  assert.equal(result.worstDecision, "block");
});

test("lockfile deep: a muted finding can clear a REVIEW verdict through the guard decision", async () => {
  const lock = await npmLock([["muted", "1.0.0"]]);
  const result = await auditLockfile(lock, {
    osvResults: [{}], deepAll: true, triageDecisions: false,
    deepGuard: guardReturning({ muted: { decision: "allow", verdict: "review" } })
  });
  assert.equal(result.results[0].decision, "safe");
});

test("lockfile deep: an unrecognised guard decision is treated as REVIEW", async () => {
  const lock = await npmLock([["odd", "1.0.0"]]);
  const result = await auditLockfile(lock, {
    osvResults: [{}], deepAll: true, triageDecisions: false,
    deepGuard: guardReturning({ odd: { decision: undefined, verdict: "safe" } })
  });
  assert.equal(result.results[0].decision, "review");
});

test("lockfile deep: the loaded config and policy reach every dependency scan", async () => {
  const lock = await npmLock([["a", "1.0.0"], ["b", "1.0.0"]]);
  const calls = [];
  const config = { failOn: "review", scanErrorPolicy: "fail-closed", mute: [{ id: "x" }] };
  const policy = { name: "strict" };
  await auditLockfile(lock, {
    osvResults: [{}, {}], deepAll: true, triageDecisions: false, config, policy,
    deepGuard: guardReturning({ a: { decision: "allow", verdict: "safe" }, b: { decision: "allow", verdict: "safe" } }, calls)
  });
  assert.equal(calls.length, 2);
  for (const { options } of calls) {
    assert.equal(options.config, config);
    assert.equal(options.scanErrorPolicy, "fail-closed");
    assert.equal(options.policy, policy);
  }
});

// --- recheck ---------------------------------------------------------------

async function recheckProject(deps) {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "pkgxray-failopen-recheck-"));
  const packages = { "": { name: "demo", version: "1.0.0" } };
  for (const name of deps) packages[`node_modules/${name}`] = { version: "1.0.0" };
  const file = path.join(dir, "package-lock.json");
  await fs.writeFile(file, JSON.stringify({ lockfileVersion: 3, packages }));
  return file;
}

const evaluator = (byName) => async (dep) => {
  if (byName[dep.name] === "explode") throw new Error("registry unreachable");
  return { verdict: byName[dep.name] };
};

test("recheck: a dependency that is BLOCK now with no baseline fails the run and is listed", async () => {
  const lock = await recheckProject(["never-triaged", "fine"]);
  const result = await recheckLockfile(lock, {
    versionDrift: false, write: false, evaluate: evaluator({ "never-triaged": "block", fine: "safe" })
  });
  assert.equal(result.exitCode, 2);
  assert.equal(result.counts.noBaselineBlocked, 1);
  assert.match(renderRecheckText(result), /BLOCK WITH NO BASELINE[\s\S]*never-triaged@1\.0\.0/);
});

test("recheck: when every evaluation errors the run fails closed", async () => {
  const lock = await recheckProject(["a", "b", "c"]);
  const result = await recheckLockfile(lock, {
    versionDrift: false, write: false, evaluate: evaluator({ a: "explode", b: "explode", c: "explode" })
  });
  assert.equal(result.counts.unknown, 3);
  assert.equal(result.exitCode, 3);
});

test("recheck: an explicit fail-closed config behaves like the default", async () => {
  const lock = await recheckProject(["a"]);
  const result = await recheckLockfile(lock, {
    versionDrift: false, write: false, config: { scanErrorPolicy: "fail-closed" }, evaluate: evaluator({ a: "explode" })
  });
  assert.equal(result.exitCode, 3);
});

test("recheck: fail-open still lets a no-baseline BLOCK fail the run", async () => {
  const lock = await recheckProject(["bad", "flaky"]);
  const result = await recheckLockfile(lock, {
    versionDrift: false, write: false, config: { scanErrorPolicy: "fail-open" },
    evaluate: evaluator({ bad: "block", flaky: "explode" })
  });
  assert.equal(result.exitCode, 2);
});

test("recheck: a block regression outranks an errored evaluation", async () => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "pkgxray-failopen-mix-"));
  const { saveDecisions, lockPathForLockfile } = require("../src/triage");
  const lock = path.join(dir, "package-lock.json");
  await fs.writeFile(lock, JSON.stringify({ lockfileVersion: 3, packages: {
    "": { name: "demo", version: "1.0.0" }, "node_modules/gone": { version: "1.0.0" }, "node_modules/flaky": { version: "1.0.0" } } }));
  const now = new Date().toISOString();
  await saveDecisions(lockPathForLockfile(lock), new Map([
    ["gone@1.0.0", { name: "gone", version: "1.0.0", decision: "allow", reason: "", decided_at: now, verdict: "safe", checkedAt: now }],
    ["flaky@1.0.0", { name: "flaky", version: "1.0.0", decision: "allow", reason: "", decided_at: now, verdict: "safe", checkedAt: now }]
  ]));
  const result = await recheckLockfile(lock, { versionDrift: false, write: false, evaluate: evaluator({ gone: "block", flaky: "explode" }) });
  assert.equal(result.exitCode, 2);
});

// --- MCP pre-scan ----------------------------------------------------------

test("mcp-audit: the package verdict follows the guard decision and the config reaches the guard", async () => {
  const FIXTURE = path.join(__dirname, "fixtures", "mcp-stdio-server.js");
  const calls = [];
  const config = { scanErrorPolicy: "fail-closed", typosquat: { enabled: true } };
  const result = await inspectMcpServer({ command: process.execPath, args: [FIXTURE] }, {
    packageRef: "npm:held-server@1.0.0", timeoutMs: 10_000, config,
    guard: async (reference, options) => {
      calls.push(options);
      return { reference, decision: "review", report: { verdict: "safe", findings: [] } };
    }
  });
  assert.equal(result.packageScan.verdict, "review");
  assert.equal(result.packageScan.reportVerdict, "safe");
  assert.equal(result.verdict, "review");
  assert.equal(calls[0].config, config);
  assert.equal(calls[0].scanErrorPolicy, "fail-closed");
  assert.equal(calls[0].typosquat, config.typosquat);
});

test("mcp-audit: a guard BLOCK decision on a REVIEW verdict halts before connecting", async () => {
  const result = await inspectMcpServer({ command: "/nonexistent/mcp" }, {
    packageRef: "npm:denied@1.0.0", timeoutMs: 500,
    guard: async (reference) => ({ reference, decision: "block", report: { verdict: "review", findings: [] } })
  });
  assert.equal(result.halted, true);
  assert.equal(result.verdict, "block");
});

// --- config loosenings are announced ---------------------------------------

function configDir(json) {
  const dir = fsSync.mkdtempSync(path.join(os.tmpdir(), "pkgxray-failopen-config-"));
  fsSync.writeFileSync(path.join(dir, ".pkgxray.json"), JSON.stringify(json));
  return dir;
}

test("config: failOn never, failOn block and fail-open each produce a warning", () => {
  const never = loadConfig({ cwd: configDir({ failOn: "never" }), env: {} });
  assert.ok(never.warnings.some((w) => /failOn "never".*disables the CI gate/.test(w)), never.warnings.join("\n"));
  const block = loadConfig({ cwd: configDir({ failOn: "block" }), env: {} });
  assert.ok(block.warnings.some((w) => /failOn "block" lets REVIEW/.test(w)));
  const open = loadConfig({ cwd: configDir({ scanErrorPolicy: "fail-open" }), env: {} });
  assert.ok(open.warnings.some((w) => /scanErrorPolicy "fail-open"/.test(w)));
});

test("config: loosenings from the environment are announced too", () => {
  const { warnings } = loadConfig({ cwd: configDir({}), env: { PKGXRAY_FAIL_ON: "never", PKGXRAY_SCAN_ERROR_POLICY: "fail-open" } });
  assert.ok(warnings.some((w) => /failOn "never"/.test(w)), warnings.join("\n"));
  assert.ok(warnings.some((w) => /fail-open/.test(w)));
});

test("config: the defaults produce no loosening warning", () => {
  const { warnings } = loadConfig({ cwd: configDir({}), env: {} });
  assert.equal(warnings.filter((w) => /failOn|fail-open/.test(w)).length, 0);
});

test("config: the environment layer overrides a repository's fail-open", () => {
  const { config } = loadConfig({ cwd: configDir({ scanErrorPolicy: "fail-open", failOn: "never" }),
    env: { PKGXRAY_SCAN_ERROR_POLICY: "fail-closed", PKGXRAY_FAIL_ON: "review" } });
  assert.equal(config.scanErrorPolicy, "fail-closed");
  assert.equal(config.failOn, "review");
});

// --- GitHub Action ---------------------------------------------------------

test("action: the scanned repository cannot set a fail-open scan-error policy", (t) => {
  const root = fsSync.mkdtempSync(path.join(os.tmpdir(), "pkgxray-failopen-action-"));
  t.after(() => fsSync.rmSync(root, { recursive: true, force: true }));
  const env = { GITHUB_WORKSPACE: root, RUNNER_TEMP: root, INPUT_PACKAGE: "ms@2.1.3", GITHUB_OUTPUT: path.join(root, "out") };
  let seen;
  runAction({ ...env, PKGXRAY_SCAN_ERROR_POLICY: "fail-open" }, (node, args, options) => {
    seen = options.env;
    fsSync.writeSync(options.stdio[1], JSON.stringify({ report: { verdict: "safe" } }));
    return { status: 0 };
  });
  assert.equal(seen.PKGXRAY_SCAN_ERROR_POLICY, "fail-closed");
  assert.equal(seen.PKGXRAY_FAIL_ON, "review");
});
