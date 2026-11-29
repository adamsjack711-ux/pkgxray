"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const path = require("node:path");
const runner = path.resolve(__dirname, "../benchmark/jev-review.js");

test("Jev evaluation previews all labeled examples and measures the actual static injection band", () => {
  const child = spawnSync(process.execPath, [runner, "--dry-run"], { encoding: "utf8", timeout: 15000 });
  assert.equal(child.status, 0, child.stderr);
  const report = JSON.parse(child.stdout);
  assert.equal(report.live, false);
  assert.equal(report.rows.length, 20);
  assert.equal(report.rows.filter(r => r.expectedInjection).length, 10);
  assert.ok(report.rows.some(r => r.staticInjectionFinding));
  assert.ok(report.rows.every(r => r.status === "preview" && r.probability === undefined));
  assert.equal(report.completed, 0);
  assert.equal(report.metrics, null);
  assert.deepEqual(report.usage, { inputTokens: 0, outputTokens: 0 });
});

test("Jev evaluation rejects conflicting modes and excessive request counts before any API call", () => {
  for (const args of [["--live", "--dry-run"], ["--live", "--repeat", "4"], ["--live", "--limit", "21"]]) {
    const child = spawnSync(process.execPath, [runner, ...args], { encoding: "utf8", timeout: 15000 });
    assert.equal(child.status, 1);
    assert.equal(child.stdout, "");
    assert.match(child.stderr, /evaluation failed/);
  }
});

test("challenge preview exposes sampling omissions and does not claim live accuracy", () => {
  const child = spawnSync(process.execPath, [path.resolve(__dirname, "../benchmark/jev-challenge.js")], { encoding: "utf8", timeout: 15000 });
  assert.equal(child.status, 0, child.stderr);
  const report = JSON.parse(child.stdout);
  assert.equal(report.independentCases, 24);
  assert.equal(report.rows.length, 48);
  assert.equal(report.requests, 0);
  assert.equal(report.metrics, null);
  const omitted = new Set(report.rows.filter(r => r.expectedInjection && r.targetMarkerSampled === false).map(r => r.name));
  assert.deepEqual([...omitted], []);
  const baseline = require("../validation/jev-challenge-2026-11-28/results.json");
  assert.equal(baseline.metrics.coverageMisses, 6, "preserve the measured selection-v1 failures");
});
