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
if ("TYPESAFE_API_KEY" in process.env || "PKGXRAY_JEV_KEY_FILE" in process.env) process.exit(8);
const report = auditEvidence(JSON.parse(fs.readFileSync(0, "utf8")), { typosquat: args.includes("--typosquat") });
const mode = ${JSON.stringify(mode)};
if (mode === "fail") process.exit(7);
if (mode === "mismatch") report.verdict = "safe";
process.stdout.write(mode === "invalid" ? "invalid JSON" : JSON.stringify(report));
`, { mode: 0o700 });
  const input = JSON.stringify({ packageName: "test-package", sourceCoverage: { complete: false } });
  fs.writeFileSync(path.join(cwd, "evidence.json"), input);

  function run({ engine, rustBin = binary, args = ["--format", "json"], stdin = input, preload, apiKey = "" } = {}) {
    const env = { ...process.env, HOME: cwd, USERPROFILE: cwd, TYPESAFE_API_KEY: apiKey, PKGXRAY_RUST_BIN: rustBin,
      PKGXRAY_JEV_KEY_FILE: path.join(cwd, "unused-jev-key"),
      PATH: `${path.dirname(process.execPath)}${path.delimiter}${process.env.PATH || ""}` };
    delete env.PKGXRAY_ENGINE;
    if (engine) env.PKGXRAY_ENGINE = engine;
    const result = spawnSync(process.execPath, [...(preload ? ["--require", preload] : []), cli, ...args], { cwd, env, input: stdin, encoding: "utf8", timeout: 20000 });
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

test("Jev gates a matching Rust preview report with one hosted request", { skip: !supported }, t => {
  const { cwd, run, invocations } = fixture(t);
  const preload = path.join(cwd, "mock-jev.cjs");
  const networkCalls = path.join(cwd, "network-calls.jsonl");
  const http = path.join(__dirname, "../src/http-client.js");
  fs.writeFileSync(preload, `
const fs = require("node:fs");
const assert = require("node:assert/strict");
require(${JSON.stringify(http)}).requestJson = async (_url, options) => {
  assert.equal(options.headers.Authorization, "Bearer test-only");
  const { model, state, questions } = JSON.parse(options.body);
  fs.appendFileSync(${JSON.stringify(networkCalls)}, JSON.stringify(state.excerpts.map(excerpt => excerpt.file)) + "\\n");
  return { model, answers: Object.fromEntries(Object.keys(questions).map(id => [id, { type: "noul", noul: 0.99 }])),
    usage: { input_tokens: 20, output_tokens: 1 } };
};
`);
  const options = {
    engine: "rust", preload, apiKey: "test-only",
    stdin: JSON.stringify({ sourceFiles: { "index.js": "module.exports = 42;" } }),
  };
  const dryRun = run({ ...options, args: ["--jev-review-dry-run", "--format", "json"] });
  const preview = JSON.parse(dryRun.stdout);
  assert.equal(preview.jevReview.status, "preview");
  assert.equal(fs.existsSync(networkCalls), false);
  assert.doesNotMatch(dryRun.stderr, /using the JavaScript engine/);

  const live = run({ ...options, args: ["--jev-gate", "--format", "json"] });
  const result = JSON.parse(live.stdout);
  assert.equal(live.code, 3);
  assert.equal(result.jevGate.status, "held");
  assert.equal(result.jevGate.staticVerdict, preview.verdict);
  assert.equal(result.jevReview.apiRequests, 1);
  assert.doesNotMatch(live.stderr, /using the JavaScript engine/);
  assert.deepEqual(fs.readFileSync(networkCalls, "utf8").trim().split("\n").map(JSON.parse), [["index.js"]]);
  assert.deepEqual(invocations(), Array.from({ length: 2 }, () => ["engine", "--file", "-", "--format", "json"]));
});
