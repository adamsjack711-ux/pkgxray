"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const { test } = require("node:test");

const cli = path.join(__dirname, "../bin/audit.js");
const auditor = path.join(__dirname, "../src/auditor.js");
const supported = process.platform === "darwin" || process.platform === "linux";

function fixture(t, mode = "match") {
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), "pkgxray-rust-preview-"));
  t.after(() => fs.rmSync(cwd, { recursive: true, force: true }));
  const binary = path.join(cwd, "engine");
  const calls = path.join(cwd, "calls.jsonl");
  fs.writeFileSync(binary, `#!/usr/bin/env node
const fs = require("node:fs");
const { auditEvidence } = require(${JSON.stringify(auditor)});
const args = process.argv.slice(2);
fs.appendFileSync(${JSON.stringify(calls)}, JSON.stringify(args) + "\\n");
const report = auditEvidence(JSON.parse(fs.readFileSync(0, "utf8")), { typosquat: args.includes("--typosquat") });
const mode = ${JSON.stringify(mode)};
if (mode === "fail") process.exit(7);
if (mode === "mismatch") report.verdict = "safe";
process.stdout.write(mode === "invalid" ? "invalid JSON" : JSON.stringify(report));
`, { mode: 0o700 });
  const input = JSON.stringify({ packageName: "test-package", sourceCoverage: { complete: false } });
  fs.writeFileSync(path.join(cwd, "evidence.json"), input);

  function run({ engine, rustBin = binary, args = ["--format", "json"], stdin = input } = {}) {
    const env = { ...process.env, HOME: cwd, USERPROFILE: cwd, TYPESAFE_API_KEY: "", PKGXRAY_RUST_BIN: rustBin,
      PATH: `${path.dirname(process.execPath)}${path.delimiter}${process.env.PATH || ""}` };
    delete env.PKGXRAY_ENGINE;
    if (engine) env.PKGXRAY_ENGINE = engine;
    const result = spawnSync(process.execPath, [cli, ...args], { cwd, env, input: stdin, encoding: "utf8", timeout: 20000 });
    assert.ifError(result.error);
    return { code: result.status, stdout: result.stdout, stderr: result.stderr };
  }

  function invocations() {
    return fs.existsSync(calls) ? fs.readFileSync(calls, "utf8").trim().split("\n").map(JSON.parse) : [];
  }

  return { cwd, run, invocations };
}

test("the default evidence command stays on JavaScript even with a Rust binary configured", t => {
  const { run, invocations } = fixture(t);
  const result = run();
  assert.equal(result.code, 3);
  assert.equal(JSON.parse(result.stdout).verdict, "review");
  assert.deepEqual(invocations(), []);
});

test("the opt-in previews Rust for stdin and file evidence without changing the CLI result", { skip: !supported }, t => {
  const { run, invocations } = fixture(t);
  const baseline = run();
  assert.deepEqual(run({ engine: "rust" }), baseline);
  assert.deepEqual(run({ engine: "rust", args: ["--file", "evidence.json", "--format", "json"] }), baseline);
  assert.deepEqual(invocations(), Array.from({ length: 2 }, () => ["engine", "--file", "-", "--format", "json"]));
});

test("a differing Rust verdict cannot change the JavaScript review decision", { skip: !supported }, t => {
  const { run, invocations } = fixture(t, "mismatch");
  const baseline = run();
  const preview = run({ engine: "rust" });
  assert.equal(preview.code, baseline.code);
  assert.equal(preview.stdout, baseline.stdout);
  assert.match(preview.stderr, /Rust report differs/);
  assert.equal(invocations().length, 1);
});

test("failed, invalid, or missing Rust backends keep the JavaScript result", { skip: !supported }, t => {
  for (const mode of ["fail", "invalid", "missing"]) {
    const { cwd, run } = fixture(t, mode);
    const baseline = run();
    const rustBin = mode === "missing" ? path.join(cwd, "missing-engine") : undefined;
    const preview = run({ engine: "rust", rustBin });
    assert.equal(preview.code, baseline.code);
    assert.equal(preview.stdout, baseline.stdout);
    assert.match(preview.stderr, /using the JavaScript engine/);
  }
});

test("parse errors and other CLI entry points never start the Rust engine", t => {
  const { run, invocations } = fixture(t);
  const malformed = { stdin: "{" };
  assert.deepEqual(run({ engine: "rust", ...malformed }), run(malformed));
  const version = { args: ["--version"] };
  assert.deepEqual(run({ engine: "rust", ...version }), run(version));
  assert.deepEqual(invocations(), []);
});

test("project-specific typosquat tuning stays on JavaScript", { skip: !supported }, t => {
  const { cwd, run, invocations } = fixture(t);
  fs.writeFileSync(path.join(cwd, ".pkgxray.json"), JSON.stringify({ typosquat: { maxDistance: 1, minLen: 5 } }));
  const baseline = run();
  const preview = run({ engine: "rust" });
  assert.equal(preview.code, baseline.code);
  assert.equal(preview.stdout, baseline.stdout);
  assert.match(preview.stderr, /custom typosquat settings/);
  assert.deepEqual(invocations(), []);
});
