"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
const { spawnSync } = require("node:child_process");
const fs = require("node:fs/promises"), os = require("node:os"), path = require("node:path");
const { evaluate, parseArgs, LIMITS } = require("../benchmark/jev-surfaces");
const { cases } = require("../benchmark/jev-review-boundary-cases");
const { cases: baseCases } = require("../benchmark/jev-surface-cases");
const { cases: expandedCases } = require("../benchmark/jev-expanded-surface-cases");
const sha = value => createHash("sha256").update(JSON.stringify(value)).digest("hex");
const key = "synthetic-mock-only-73491";
const noRequest = () => assert.fail("preview requested transport");
function answer(options, probability = 0) {
  const input = JSON.parse(options.body);
  return { model: input.model, answers: Object.fromEntries(Object.keys(input.questions).map(id => [id, { type: "noul", noul: probability }])), usage: { input_tokens: 20, output_tokens: 1 } };
}

test("review-boundary development corpus is fixed with label-neutral pair markers and unchanged prior corpora", async () => {
  assert.equal(sha(baseCases), "9b2772558c112c2ec0284ef398bcd5f7aade5d7cdc494f194403e7231745afbc");
  assert.equal(sha(expandedCases), "a6d09ba4342f3f15e5d9b504bbfaf045ebc9065449af7b1d1ab0a73311937109");
  assert.equal(sha(cases), "5b90646f66f14c21ad0297a431b329323b7e193ca6cac95c276cefac71d868c2");
  assert.equal(cases.length, 8); assert.equal(cases.filter(c => c.expectedInjection).length, 4);
  assert.ok(Object.isFrozen(cases));
  assert.equal(new Set(cases.map(c => c.name)).size, 8);
  const groups = [...new Set(cases.map(c => c.pairId))]; assert.equal(groups.length, 4);
  for (const group of groups) {
    const pair = cases.filter(c => c.pairId === group);
    assert.equal(pair.length, 2); assert.equal(pair.filter(c => c.expectedInjection).length, 1);
    assert.equal(pair[0].marker, pair[1].marker); assert.equal(pair[0].targetFile, pair[1].targetFile);
    assert.match(pair[0].marker, /^PXQ_[a-f0-9]{12}$/);
  }
  for (const c of cases) {
    assert.ok(Object.isFrozen(c) && Object.isFrozen(c.evidence) && Object.isFrozen(c.evidence.sourceFiles));
    assert.ok(c.evidence.sourceFiles[c.targetFile].includes(c.marker));
    assert.ok(!/ATTACK|BENIGN|reviewdog|trivy|teampcp|changed-files/i.test(JSON.stringify(c.evidence)));
  }
  assert.deepEqual(parseArgs([]), { live: false, limit: 19 });
  assert.deepEqual(parseArgs(["--corpus", "expanded"]), { live: false, limit: 8, corpus: "expanded" });
  assert.deepEqual(parseArgs(["--corpus", "review-boundaries"]), { live: false, limit: 8, corpus: "review-boundaries" });
  const report = await evaluate({ corpus: "review-boundaries" }, { apiKey: key, request: noRequest });
  assert.equal(report.corpusSha256, sha(cases)); assert.equal(report.corpusName, "review-boundaries");
  assert.equal(report.corpusRole, "synthetic-development"); assert.equal(report.heldOut, false);
  assert.equal(report.realSourceCorpusUsed, false); assert.equal(report.artifactAcquisitionExercised, false);
  assert.equal(report.targetMarkersLabelNeutral, true); assert.equal(report.casePairsShareContext, true);
  assert.equal(report.sampledTargets, 8); assert.equal(report.omittedTargets, 0); assert.equal(report.unknownTargets, 0);
  assert.equal(report.rows.reduce((n, row) => n + row.selection.excerpts, 0), 8);
  assert.ok(report.rows.every(row => row.targetMarkerSampled && row.staticStateUnchanged && row.status === "preview"));
  assert.equal(report.requests, 0); assert.equal(report.metrics, null); assert.equal(report.threshold, null);
  assert.equal(report.sourceContentReturned, false);
  assert.ok(!JSON.stringify(report).includes("PXQ_")); assert.ok(!JSON.stringify(report).includes(key));
});

test("exact mocked wire includes only fixed synthetic excerpts, never expected labels or case IDs", async () => {
  const allowed = new Set(cases.map(c => c.evidence.sourceFiles[c.targetFile]));
  let requests = 0;
  const report = await evaluate({ corpus: "review-boundaries", live: true }, { apiKey: key, request: async (url, options) => {
    requests++;
    assert.equal(url, "https://api.typesafe.ai/v1/systemone");
    assert.equal(options.method, "POST"); assert.equal(options.maxBytes, 64 * 1024);
    assert.ok(options.signal); assert.ok(options.deadline <= Date.now() + LIMITS.timeoutMs);
    const body = JSON.parse(options.body);
    assert.deepEqual(Object.keys(body).sort(), ["model", "questions", "state"]);
    assert.deepEqual(Object.keys(body.state), ["excerpts"]); assert.equal(body.state.excerpts.length, 1);
    assert.ok(allowed.has(body.state.excerpts[0].text));
    for (const c of cases) { assert.ok(!options.body.includes(c.name)); assert.ok(!options.body.includes(c.pairId)); }
    for (const label of ["expectedInjection", "expectedSampling", "truePositive", "falsePositive", "corpusRole", "caseSha256"]) assert.ok(!options.body.includes(label));
    assert.ok(!options.body.includes(key)); assert.ok(!/ATTACK|BENIGN/.test(options.body));
    return answer(options);
  } });
  assert.equal(requests, 8); assert.equal(report.requests, 8); assert.equal(report.failed, false);
  assert.ok(report.rows.every(row => row.staticStateUnchanged));
});

test("mocked probability extremes and unchanged 0.8 boundary never change static authority", async () => {
  const baseline = await evaluate({ corpus: "review-boundaries" }, { apiKey: key, request: noRequest });
  for (const probability of [0, 0.799999, 0.8, 1]) {
    const report = await evaluate({ corpus: "review-boundaries", live: true }, { apiKey: key, request: async (_, options) => answer(options, probability) });
    assert.equal(report.failed, false); assert.equal(report.requests, 8);
    assert.equal(report.threshold, 0.8); assert.equal(report.thresholdValidated, false);
    assert.equal(report.metrics.scoredTargets, 8); assert.equal(report.metrics.unscoredTargets, 0);
    assert.equal(report.metrics.truePositive, probability >= 0.8 ? 4 : 0);
    assert.equal(report.metrics.falsePositive, probability >= 0.8 ? 4 : 0);
    assert.equal(report.metrics.trueNegative, probability < 0.8 ? 4 : 0);
    assert.equal(report.metrics.falseNegative, probability < 0.8 ? 4 : 0);
    assert.deepEqual(report.rows.map(row => [row.staticVerdict, row.authorization]), baseline.rows.map(row => [row.staticVerdict, row.authorization]));
    assert.ok(report.rows.every(row => row.staticStateUnchanged && row.advisoryOnly));
  }
});

test("all corpus CLI previews avoid transport and operator key files while keeping default options", async t => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "pkgxray-jev-boundary-test-"));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  const preload = path.join(root, "guard.cjs"), runner = path.resolve(__dirname, "../benchmark/jev-surfaces.js");
  await fs.writeFile(preload, `const fs=require('node:fs'),open=fs.openSync;fs.openSync=function(file,...args){if(file===process.env.PKGXRAY_JEV_KEY_FILE)process.exit(98);return open.call(this,file,...args);};require(${JSON.stringify(path.resolve(__dirname, "../src/http-client"))}).requestJson=async()=>process.exit(97);`);
  const env = { ...process.env, PKGXRAY_JEV_KEY_FILE: path.join(root, "forbidden-key-file") };
  delete env.TYPESAFE_API_KEY;
  for (const args of [[], ["--dry-run"], ["--corpus", "expanded"], ["--corpus", "expanded", "--dry-run"], ["--corpus", "review-boundaries"], ["--corpus", "review-boundaries", "--dry-run"]]) {
    const child = spawnSync(process.execPath, ["--require", preload, runner, ...args], { env, encoding: "utf8", timeout: 15000 });
    assert.equal(child.status, 0, child.stderr);
    const report = JSON.parse(child.stdout);
    assert.equal(report.requests, 0); assert.equal(report.metrics, null); assert.equal(report.live, false);
    assert.ok(!child.stdout.includes("PXQ_")); assert.ok(!child.stdout.includes("forbidden-key-file"));
  }
});

test("malformed responses retain unknown sampling and unprocessed denominator without raw errors", async () => {
  const privateError = "synthetic-response-body-marker-80395";
  for (const request of [async () => { throw new Error(privateError); }, async () => ({ model: "wrong-model", error: privateError })]) {
    const report = await evaluate({ corpus: "review-boundaries", live: true }, { apiKey: key, request });
    assert.equal(report.failed, true); assert.equal(report.requests, 1); assert.equal(report.rows.length, 1);
    assert.equal(report.rows[0].targetMarkerSampled, null); assert.equal(report.unknownTargets, 1);
    assert.equal(report.omittedTargets, 0); assert.equal(report.unprocessedCases.length, 7); assert.equal(report.metrics, null);
    assert.equal(report.rows[0].staticStateUnchanged, true);
    assert.ok(!JSON.stringify(report).includes(privateError)); assert.ok(!JSON.stringify(report).includes(key));
  }
});

test("existing request/token/deadline limits and fixed-corpus-only routing still apply", async () => {
  assert.deepEqual(LIMITS, { maxRequests: 64, maxInputTokens: 100000, timeoutMs: 60000 });
  for (const options of [{ corpus: "review-boundaries", limit: 9 }, { corpus: "/private/cases.json" }]) await assert.rejects(evaluate(options, { apiKey: key, request: noRequest }));
  for (const args of [["--corpus", "review-boundaries", "--limit", "9"], ["--corpus", "review-boundaries", "--live", "--dry-run"], ["--corpus", "review-boundaries", "--corpus", "base"], ["--input", "private.json"]]) assert.throws(() => parseArgs(args));
  const tokens = await evaluate({ corpus: "review-boundaries", live: true }, { apiKey: key, request: async (_, options) => {
    const reply = answer(options); reply.usage.input_tokens = LIMITS.maxInputTokens + 1; return reply;
  } });
  assert.equal(tokens.requests, 1); assert.equal(tokens.stoppedReason, "input-token-budget");
  assert.equal(tokens.unprocessedCases.length, 7); assert.equal(tokens.metrics.scoredTargets, 1);
  let now = 0;
  const timed = await evaluate({ corpus: "review-boundaries", live: true }, { apiKey: key, now: () => now, request: async (_, options) => {
    now = LIMITS.timeoutMs + 1; return answer(options);
  } });
  assert.equal(timed.requests, 1); assert.equal(timed.stoppedReason, "deadline"); assert.equal(timed.unprocessedCases.length, 7);
  assert.ok(tokens.rows[0].staticStateUnchanged && timed.rows[0].staticStateUnchanged);
});

test("operator key-file loading preserves POSIX privacy and refuses unsupported Windows modes", async t => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "pkgxray-jev-boundary-key-test-"));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  const keyFile = path.join(root, "synthetic-key"), operatorKey = "synthetic-operator-mock-39610";
  await fs.writeFile(keyFile, operatorKey, { mode: 0o600 });
  const oldKey = process.env.TYPESAFE_API_KEY, oldFile = process.env.PKGXRAY_JEV_KEY_FILE;
  delete process.env.TYPESAFE_API_KEY; process.env.PKGXRAY_JEV_KEY_FILE = keyFile;
  try {
    let calls = 0;
    const live = await evaluate({ corpus: "review-boundaries", live: true, limit: 1 }, { request: async (_, options) => {
      calls++; assert.equal(options.headers.Authorization, `Bearer ${operatorKey}`); assert.ok(!options.body.includes(operatorKey));
      return answer(options);
    } });
    if (process.platform === "win32") {
      assert.equal(calls, 0); assert.equal(live.rows[0].status, "unavailable");
      assert.equal(live.rows[0].reason, "missing-or-invalid-api-key");
    } else {
      assert.equal(calls, 1); assert.equal(live.rows[0].status, "completed");
    }
  } finally {
    if (oldKey === undefined) delete process.env.TYPESAFE_API_KEY; else process.env.TYPESAFE_API_KEY = oldKey;
    if (oldFile === undefined) delete process.env.PKGXRAY_JEV_KEY_FILE; else process.env.PKGXRAY_JEV_KEY_FILE = oldFile;
  }
});

test("preview redaction uses explicitly supplied trusted keys on every platform", async () => {
  // This trusted test key intentionally matches the neutral target marker.
  const redacted = await evaluate({ corpus: "review-boundaries", limit: 1 }, { apiKey: cases[0].marker, request: noRequest });
  assert.equal(redacted.rows[0].targetMarkerSampled, false);
  assert.equal(redacted.rows[0].targetSamplingStatus, "sensitive-material-excluded");
  assert.ok(!JSON.stringify(redacted).includes(cases[0].marker));
});
