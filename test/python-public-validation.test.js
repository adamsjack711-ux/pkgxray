"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs/promises");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const { CONTROLS, runValidation, parseArgs } = require("../scripts/validate-python-public");
const runner = path.resolve(__dirname, "../scripts/validate-python-public.js");
const marker = "SOURCE-OR-SECRET-MARKER-82397";
function resultFor(reference) {
  const pin = CONTROLS.find(pin => pin.reference === reference);
  const digest = crypto.createHash("sha256").update(reference).digest("hex");
  return { sourceFiles: { "demo/module.py": marker }, resolved: { packageName: pin.name, version: pin.version,
    archiveFormat: "wheel", artifactFilename: "demo-1.0-py3-none-any.whl", sha256: digest,
    integrity: `sha256-${Buffer.from(digest, "hex").toString("base64")}`,
    wheelRecordIntegrity: { status: "verified", recordPath: "demo.dist-info/RECORD", filesVerified: 1, algorithms: ["sha256"], signatureVerification: "not-performed" } },
    report: { verdict: "review", findings: [{ severity: "medium", category: "unsupported-behavior", file: "demo/module.py", line: 1, snippet: marker, rationale: marker }] },
    decision: "review", assessment: { engine: { buildId: "a".repeat(64) }, checks: { source: "completed", wheelRecord: "verified", vulnerabilities: "disabled", directDependencies: "not-requested", provenance: "not-requested" },
      authorization: { mandatoryHoldReasons: ["unsupported-behavior"], behavioralCoverage: "partial" } },
    sourceCoverage: { complete: true, scannedFiles: 1, inventoryFiles: 1, skippedFiles: 0, truncatedFiles: 0, behavioralScope: "python-manifests-text-and-limited-source-signals", artifactScope: "single-wheel", reasons: ["unresolved runtime target: " + marker] },
    jevReview: { request: { text: marker } }, quarantinePath: marker };
}
test("default plan uses the fixed cohort and cannot invoke guard/network", async () => {
  const report = await runValidation({}, { guard: () => assert.fail("default called guard") });
  assert.equal(report.mode, "offline-plan");
  assert.equal(report.rows.length, 8);
  assert.ok(report.rows.every(row => row.status === "planned" && row.label === "established-control-unlabelled"));
  assert.equal(report.summary.attempted, 0);
  assert.equal(report.summary.metrics, null);
  assert.match(report.labelPolicy, /not independently certified/);
  assert.ok(Object.isFrozen(CONTROLS)); assert.ok(CONTROLS.every(Object.isFrozen));
});
test("explicit scans forward only static acquisition options and persist no source excerpts", async () => {
  const calls = [];
  const report = await runValidation({ runNetwork: true }, { guard: async (reference, options) => {
    calls.push(reference);
    assert.deepEqual(options, { pypiArtifact: "wheel", vulnerabilityCheck: false, githubMetadata: false, githubDiff: false, provenance: false,
      keepStaging: false, sourceScan: true, scanDependencies: false, policy: "safe-only" });
    const result = resultFor(reference);
    if (reference === "pypi:idna@3.10") result.report.findings.push({ severity:"medium", category:"unsupported-behavior", file:"demo/large.py", snippet:marker, rationale:"The limited Python source-signal pass reached a resource bound." });
    return result;
  }});
  assert.deepEqual(calls, CONTROLS.map(pin => pin.reference));
  assert.equal(report.summary.scanned, 8); assert.equal(report.summary.errors, 0);
  assert.deepEqual(report.summary.verdicts, { safe: 0, review: 8, block: 0, unknown: 0 });
  assert.equal(report.summary.metrics, null);
  assert.equal(report.summary.sourceSignalBudgetLimitedCases, 1);
  assert.deepEqual(report.rows[5].analysisLimitations,[{category:"python-source-signal-resource-bound",file:"demo/large.py"}]);
  assert.equal(report.jevRequested, false); assert.equal(report.packageCodeExecuted, false);
  assert.ok(report.rows.every(row => row.artifact.registryIntegrityVerified && row.artifact.wheelRecord.status === "verified"));
  assert.ok(report.rows.every(row => row.checks.vulnerabilities === "disabled" && row.checks.jev === "disabled" && row.authorization.installationAuthorized === false));
  assert.ok(report.rows.every(row => row.coverage.limitations[0].category === "unresolved-runtime-reference"));
  assert.ok(!JSON.stringify(report).includes(marker));
});
test("failed cases stay in place with redacted errors and are never replaced", async () => {
  let called = 0;
  const report = await runValidation({ runNetwork: true }, { guard: async reference => {
    called++; if (called === 2) throw new Error("Wheel RECORD rejected: " + marker);
    if (called === 4) { const result = resultFor(reference); result.resolved.integrity = "wrong"; return result; }
    return resultFor(reference);
  }});
  assert.equal(called, 8); assert.equal(report.rows.length, 8);
  assert.equal(report.rows[1].reference, CONTROLS[1].reference);
  assert.equal(report.rows[1].status, "scan-error"); assert.equal(report.rows[1].errorCategory, "wheel-record-rejected");
  assert.equal(report.rows[3].status, "scan-error");
  assert.equal(report.summary.scanned, 6); assert.equal(report.summary.errors, 2);
  assert.ok(!JSON.stringify(report).includes(marker));
});
test("CLI is offline by default, rejects arbitrary cohorts/options and never overwrites a record", async t => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "pkgxray-python-public-test-"));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  const output = path.join(root, "record.json");
  const first = spawnSync(process.execPath, [runner, "--output", output], { encoding: "utf8", timeout: 15000 });
  assert.equal(first.status, 0, first.stderr);
  const saved = await fs.readFile(output, "utf8"); assert.equal(JSON.parse(saved).mode, "offline-plan");
  const second = spawnSync(process.execPath, [runner, "--output", output], { encoding: "utf8", timeout: 15000 });
  assert.equal(second.status, 1); assert.equal(await fs.readFile(output, "utf8"), saved);
  for (const args of [["--cases", "private.json"], ["--jev-review"], ["--run-network", "--unknown"], ["--output"]]) {
    assert.throws(() => parseArgs(args));
    const result = spawnSync(process.execPath, [runner, ...args], { encoding: "utf8", timeout: 15000 });
    assert.equal(result.status, 1); assert.equal(result.stdout, "");
  }
});
