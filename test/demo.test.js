"use strict";

const assert = require("node:assert/strict");
const test = require("node:test");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const { auditEvidence } = require("../src/auditor");
const evidence = require("../src/demo-evidence.json");
const CLI = path.resolve(__dirname, "../bin/audit.js");

function run(args = [], options = {}) {
  const result = spawnSync(process.execPath, [CLI, "demo", ...args], {
    encoding: "utf8", timeout: 10000, ...options
  });
  assert.ifError(result.error);
  return result;
}

test("demo reports come from real static analysis with the three expected verdicts", () => {
  const result = run(["--format", "json"]);
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stderr, "");
  const demo = JSON.parse(result.stdout);
  assert.equal(demo.schemaVersion, 1);
  assert.equal(demo.mode, "demo");
  assert.deepEqual(demo.examples.map(e => e.report.verdict), ["safe", "review", "block"]);
  assert.deepEqual(demo.examples.map(e => e.scanExitCode), [0, 3, 2]);
  for (let i = 0; i < evidence.length; i += 1) {
    assert.deepEqual(demo.examples[i].report, auditEvidence(evidence[i].evidence));
  }
  assert.ok(demo.examples[1].report.findings.some(f => f.category === "install-hook" && f.severity === "medium"));
  assert.ok(demo.examples[2].report.findings.some(f => f.category === "credential-access" && f.severity === "high"));
  // Keep the established onboarding evidence and the packaged example aligned.
  assert.deepEqual(evidence[2].evidence, require("../examples/onboarding-malicious.json"));
});

test("demo explains next actions and distinguishes completion from scan exit codes", () => {
  const result = run();
  assert.equal(result.status, 0, result.stderr);
  for (const verdict of ["SAFE", "REVIEW", "BLOCK"]) assert.ok(result.stdout.includes(`**${verdict} —`));
  assert.equal((result.stdout.match(/Next step:/g) || []).length, 3);
  assert.match(result.stdout, /SAFE is not proof of harmlessness/);
  assert.match(result.stdout, /REVIEW does not mean malware/);
  assert.match(result.stdout, /Do not install or run/);
  assert.match(result.stdout, /Demo completion exits 0/);
  assert.match(result.stdout, /pkgxray guard npm:express@4\.21\.0/);
  assert.match(result.stdout, /HIGH credential-access in `index\.js`/);
  assert.doesNotMatch(result.stdout, /Parameter grades:/);
});

test("demo works outside a checkout without applying local policy or writing files", t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "pkgxray-demo-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const config = JSON.stringify({ policy: "allow-review", mute: [{ check: "install-hook", reason: "test" }] });
  fs.writeFileSync(path.join(dir, ".pkgxray.json"), config);
  const result = run(["--format", "json"], { cwd: dir });
  assert.equal(result.status, 0, result.stderr);
  assert.equal(JSON.parse(result.stdout).examples[1].report.verdict, "review");
  assert.deepEqual(fs.readdirSync(dir), [".pkgxray.json"]);
  assert.equal(fs.readFileSync(path.join(dir, ".pkgxray.json"), "utf8"), config);
});

test("demo rejects scan targets and flags rather than silently ignoring them", () => {
  for (const args of [["npm:express"], ["--policy", "allow-review"], ["--file", "input.json"], ["--yes-run-untrusted-code"], ["--format"], ["--format", "html"]]) {
    const result = run(args);
    assert.equal(result.status, 1, args.join(" "));
    assert.equal(result.stdout, "");
    assert.match(result.stderr, /Unsupported demo option|--format must be/);
  }
  const help = run(["--help"]);
  assert.equal(help.status, 0);
  assert.match(help.stderr, /pkgxray demo/);
  assert.equal(help.stdout, "");
});
