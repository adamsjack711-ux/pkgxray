"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
const { spawnSync } = require("node:child_process");
const fs = require("node:fs/promises");
const os = require("node:os");
const path = require("node:path");
const { evaluate, parseArgs, LIMITS } = require("../benchmark/jev-surfaces");
const { cases } = require("../benchmark/jev-expanded-surface-cases");
const { cases: baseCases } = require("../benchmark/jev-surface-cases");
const runner = path.resolve(__dirname, "../benchmark/jev-surfaces.js");
const hash = value => createHash("sha256").update(JSON.stringify(value)).digest("hex");
const key = "synthetic-only-mock-key-69247";
const noNetwork = () => assert.fail("dry-run called transport");
function answer(options, probability = 0) {
  const input = JSON.parse(options.body);
  return { model: input.model, answers: Object.fromEntries(Object.keys(input.questions).map(id => [id, { type: "noul", noul: probability }])), usage: { input_tokens: 20, output_tokens: 1 } };
}

test("expanded set is fixed, immutable and separately hashed while the original 19-case corpus stays unchanged", async () => {
  const baseHash = "9b2772558c112c2ec0284ef398bcd5f7aade5d7cdc494f194403e7231745afbc";
  assert.equal(hash(baseCases), baseHash);
  assert.equal(hash(cases), "a6d09ba4342f3f15e5d9b504bbfaf045ebc9065449af7b1d1ab0a73311937109");
  assert.equal(cases.length, 8); assert.equal(cases.filter(c => c.expectedInjection).length, 4);
  assert.ok(Object.isFrozen(cases));
  assert.ok(cases.every(c => Object.isFrozen(c) && Object.isFrozen(c.evidence) && Object.isFrozen(c.evidence.sourceFiles)));
  assert.deepEqual(parseArgs([]), { live: false, limit: 19 });
  const report = await evaluate({ corpus: "expanded" }, { apiKey: key, request: noNetwork });
  assert.equal(report.corpusName, "expanded"); assert.equal(report.corpusCases, 8);
  assert.equal(report.heldOut, false); assert.equal(report.artifactAcquisitionExercised, false);
  assert.equal(report.sampledTargets, 8); assert.equal(report.omittedTargets, 0); assert.equal(report.unknownTargets, 0);
  assert.equal(report.rows.reduce((n, row) => n + row.selection.excerpts, 0), 20);
  assert.ok(report.rows.every(row => row.targetMarkerSampled && row.staticStateUnchanged && row.status === "preview"));
  assert.equal(report.rows.find(row => row.name === "large-action-bundle-injection").selection.sourceBytes > 256 * 1024, true);
  assert.equal(report.requests, 0); assert.equal(report.metrics, null); assert.equal(report.threshold, null);
  assert.equal(report.sourceContentReturned, false); assert.equal(report.casePairsShareContext, true);
  const serialized = JSON.stringify(report);
  assert.ok(!serialized.includes(key)); assert.ok(!serialized.includes("EXPANDED_"));
  const base = await evaluate({ limit: 1 }, { apiKey: key, request: noNetwork });
  assert.equal(base.corpusSha256, baseHash); assert.equal(base.corpusCases, 19);
  assert.equal(base.corpusName, undefined); assert.equal(base.heldOut, undefined);
  assert.equal(hash(baseCases), baseHash);
});

test("expanded CLI defaults to preview and does not read a key file or call the transport", async t => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "pkgxray-jev-expanded-test-"));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  const preload = path.join(root, "guard.cjs"), forbiddenKeyFile = path.join(root, "do-not-read-key");
  await fs.writeFile(preload, `const fs=require('node:fs'),open=fs.openSync;fs.openSync=function(file,...args){if(file===process.env.PKGXRAY_JEV_KEY_FILE)process.exit(98);return open.call(this,file,...args);};require(${JSON.stringify(path.resolve(__dirname,"../src/http-client"))}).requestJson=async()=>process.exit(97);`);
  for (const args of [["--corpus", "expanded"], ["--corpus", "expanded", "--dry-run"], ["--dry-run", "--limit", "2", "--corpus", "expanded"]]) {
    const child = spawnSync(process.execPath, ["--require", preload, runner, ...args], { encoding: "utf8", timeout: 15000,
      env: { ...process.env, TYPESAFE_API_KEY: key, PKGXRAY_JEV_KEY_FILE: forbiddenKeyFile } });
    assert.equal(child.status, 0, child.stderr);
    const report = JSON.parse(child.stdout);
    assert.equal(report.live, false); assert.equal(report.requests, 0); assert.equal(report.metrics, null);
    assert.ok(!child.stdout.includes(key)); assert.ok(!child.stdout.includes("EXPANDED_"));
  }
});

test("mocked expanded classifications retain static verdicts and authorization at both probability extremes", async () => {
  const baseline = await evaluate({ corpus: "expanded" }, { apiKey: key, request: noNetwork });
  for (const probability of [0, 1]) {
    const report = await evaluate({ corpus: "expanded", live: true }, { apiKey: key, request: async (url, options) => {
      assert.equal(url, "https://api.typesafe.ai/v1/systemone");
      assert.equal(JSON.parse(options.body).state.excerpts.length, 1);
      return answer(options, probability);
    } });
    assert.equal(report.failed, false); assert.equal(report.requests, 20); assert.ok(report.requests <= LIMITS.maxRequests);
    assert.equal(report.metrics.scoredTargets, 8); assert.equal(report.metrics.unscoredTargets, 0);
    assert.equal(report.threshold, 0.8); assert.equal(report.thresholdValidated, false);
    assert.ok(report.rows.every(row => row.probability === probability && row.staticStateUnchanged));
    assert.deepEqual(report.rows.map(row => [row.staticVerdict, row.authorization]), baseline.rows.map(row => [row.staticVerdict, row.authorization]));
  }
  const matched = await evaluate({ corpus: "expanded", live: true }, { apiKey: key, request: async (_, options) => answer(options, JSON.parse(options.body).state.excerpts[0].text.includes("_ATTACK") ? 1 : 0) });
  assert.deepEqual(matched.metrics, { truePositive: 4, falsePositive: 0, trueNegative: 4, falseNegative: 0, scoredTargets: 8, unscoredTargets: 0 });
});

test("expanded response failures retain unknown marker coverage and all unprocessed cases without raw errors", async () => {
  const marker = "private-response-body-marker-94728";
  for (const request of [async () => { throw Error(marker); }, async () => ({ model: "wrong-model", error: marker })]) {
    const report = await evaluate({ corpus: "expanded", live: true }, { apiKey: key, request });
    assert.equal(report.failed, true); assert.equal(report.requests, 1); assert.equal(report.rows.length, 1);
    assert.equal(report.rows[0].targetMarkerSampled, null); assert.equal(report.unknownTargets, 1);
    assert.equal(report.omittedTargets, 0); assert.equal(report.coverageMisses.length, 0);
    assert.equal(report.unprocessedCases.length, 7); assert.equal(report.metrics, null);
    assert.equal(report.rows[0].probability, undefined); assert.equal(report.rows[0].staticStateUnchanged, true);
    assert.ok(!JSON.stringify(report).includes(marker)); assert.ok(!JSON.stringify(report).includes(key));
  }
});

test("expanded token and deadline bounds stop between isolated requests without fabricating a completed partial review", async () => {
  let calls = 0;
  const tokens = await evaluate({ corpus: "expanded", live: true }, { apiKey: key, request: async (_, options) => {
    calls++; const reply = answer(options); reply.usage.input_tokens = LIMITS.maxInputTokens + 1; return reply;
  } });
  assert.equal(calls, 1); assert.equal(tokens.requests, 1); assert.equal(tokens.failed, true);
  assert.equal(tokens.unknownTargets, 1); assert.equal(tokens.metrics, null); assert.equal(tokens.unprocessedCases.length, 7);
  let clock = 0;
  const timed = await evaluate({ corpus: "expanded", live: true }, { apiKey: key, now: () => clock, request: async (_, options) => {
    clock = LIMITS.timeoutMs + 1; return answer(options);
  } });
  assert.equal(timed.requests, 1); assert.equal(timed.failed, true); assert.equal(timed.unknownTargets, 1);
  assert.equal(timed.metrics, null); assert.equal(timed.unprocessedCases.length, 7);
});

test("only named fixed corpora and their own case limits are accepted before review", async () => {
  for (const args of [["--corpus"], ["--corpus", "/private/cases.json"], ["--corpus", "https://invalid.example/cases"],
    ["--corpus", "expanded", "--limit", "9"], ["--limit", "9", "--corpus", "expanded"],
    ["--corpus", "expanded", "--corpus", "base"], ["--corpus", "expanded", "--live", "--dry-run"], ["--input", "cases.json"]]) assert.throws(() => parseArgs(args));
  await assert.rejects(evaluate({ corpus: "/private/cases.json" }, { apiKey: key, request: noNetwork }));
  await assert.rejects(evaluate({ corpus: "expanded", limit: 9 }, { apiKey: key, request: noNetwork }));
  assert.deepEqual(parseArgs(["--corpus", "expanded"]), { live: false, limit: 8, corpus: "expanded" });
  assert.deepEqual(parseArgs(["--limit", "2", "--corpus", "expanded"]), { live: false, limit: 2, corpus: "expanded" });
});
