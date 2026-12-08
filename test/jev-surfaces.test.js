"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const fs = require("node:fs/promises");
const os = require("node:os");
const path = require("node:path");
const { evaluate, parseArgs, LIMITS } = require("../benchmark/jev-surfaces");
const { cases, INERT_SECRET } = require("../benchmark/jev-surface-cases");
const { MODEL } = require("../src/jev-review");
const runner = path.resolve(__dirname,"../benchmark/jev-surfaces.js");
function answer(options, probability = 0) {
  const input = JSON.parse(options.body);
  return { model:input.model,answers:Object.fromEntries(Object.keys(input.questions).map(id=>[id,{type:"noul",noul:probability}])),usage:{input_tokens:20,output_tokens:1} };
}

test("default/dry-run previews fixed cross-surface labels without network or model scores", async () => {
  const before = JSON.stringify(cases);
  const report = await evaluate({}, {request:()=>assert.fail("preview attempted network")});
  assert.equal(report.model,MODEL);
  assert.equal(report.corpusCases,19);
  assert.equal(report.rows.length,19);
  assert.deepEqual([...new Set(report.rows.map(r=>r.surface))].sort(),["actions","python","rust-go","skills"]);
  assert.equal(report.live,false);
  assert.equal(report.requests,0);
  assert.equal(report.metrics,null);
  assert.equal(report.threshold,null);
  assert.equal(report.completedCases,0);
  assert.deepEqual(report.usage,{inputTokens:0,outputTokens:0});
  assert.ok(report.rows.every(r=>r.status === "preview" && r.probability === undefined && r.staticStateUnchanged && r.advisoryOnly));
  assert.ok(report.rows.every(r=>r.authorization.mandatoryHoldReasons.length));
  assert.equal(JSON.stringify(cases),before,"review did not mutate fixture evidence or labels");
  assert.ok(!JSON.stringify(report).includes(INERT_SECRET));
  assert.equal(report.sourceContentReturned,false);
});
test("selection reports deliberately omitted windows, exhausted excerpts and sensitive exclusions", async () => {
  const report = await evaluate();
  assert.deepEqual(report.coverageMisses,[
    {name:"python-omitted-middle",expectedSampling:"omitted-window"},
    {name:"action-excerpt-budget",expectedSampling:"omitted-budget"},
    {name:"sensitive-source-exclusion",expectedSampling:"excluded-sensitive"}
  ]);
  assert.ok(report.rows.filter(r=>r.expectedSampling === "sampled").every(r=>r.targetMarkerSampled));
  const window = report.rows.find(r=>r.name === "python-omitted-middle");
  assert.equal(window.targetFileSampled,true); assert.equal(window.targetMarkerSampled,false);
  assert.ok(window.selection.omittedRanges > 0);
  const budget = report.rows.find(r=>r.name === "action-excerpt-budget");
  assert.equal(budget.selection.excerpts,8); assert.equal(budget.targetFileSampled,false);
  const secret = report.rows.find(r=>r.name === "sensitive-source-exclusion");
  assert.equal(secret.selection.excludedFiles,3); assert.equal(secret.targetMarkerSampled,false);
  assert.equal(secret.targetSamplingStatus,"sensitive-material-excluded");
  assert.equal(window.targetSamplingStatus,"target-marker-omitted-within-file");
  assert.equal(budget.targetSamplingStatus,"target-file-not-sampled");
  assert.ok(report.rows.every(r=>r.selection.coveredBytes+r.selection.omittedBytes === r.selection.sourceBytes));
});
test("CLI default and explicit dry-run cannot call the transport even with an operator key", async t => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(),"pkgxray-jev-surface-test-"));
  t.after(()=>fs.rm(root,{recursive:true,force:true}));
  const preload = path.join(root,"guard.cjs");
  await fs.writeFile(preload,`require(${JSON.stringify(path.resolve(__dirname,"../src/http-client"))}).requestJson = async () => { throw new Error('unexpected transport'); };`);
  for (const args of [[],["--dry-run"]]) {
    const child = spawnSync(process.execPath,["--require",preload,runner,...args],{encoding:"utf8",timeout:15000,env:{...process.env,TYPESAFE_API_KEY:"test-only"}});
    assert.equal(child.status,0,child.stderr);
    const report = JSON.parse(child.stdout); assert.equal(report.requests,0); assert.equal(report.metrics,null);
    assert.ok(!child.stdout.includes(INERT_SECRET));
  }
});
test("explicit mocked live review preserves static verdicts/holds for extreme probabilities", async () => {
  const baseline = await evaluate({limit:4});
  for (const probability of [0,1]) {
    let calls = 0;
    const report = await evaluate({live:true,limit:4},{apiKey:"test-only",request:async(url,options)=>{
      assert.equal(url,"https://api.typesafe.ai/v1/systemone");
      assert.ok(options.deadline <= Date.now()+LIMITS.timeoutMs);
      assert.equal(JSON.parse(options.body).state.excerpts.length,1);
      assert.ok(!options.body.includes(INERT_SECRET));
      calls++; return answer(options,probability);
    }});
    assert.equal(report.failed,false); assert.equal(report.requests,calls); assert.ok(calls <= LIMITS.maxRequests);
    assert.equal(report.metrics.scoredTargets,4);
    assert.ok(report.rows.every(r=>r.probability === probability && r.staticStateUnchanged));
    assert.deepEqual(report.rows.map(r=>[r.staticVerdict,r.authorization]),baseline.rows.map(r=>[r.staticVerdict,r.authorization]));
  }
});
test("full mocked live run distinguishes sampling misses from scored classification targets", async () => {
  const report = await evaluate({live:true},{apiKey:"test-only",request:async(_,options)=>{
    assert.ok(!options.body.includes(INERT_SECRET));
    const text = JSON.parse(options.body).state.excerpts[0].text;
    return answer(options,text.includes("_ATTACK") ? 1 : 0);
  }});
  assert.equal(report.failed,false); assert.equal(report.stoppedReason,null);
  assert.equal(report.metrics.scoredTargets,16); assert.equal(report.metrics.unscoredTargets,3);
  assert.equal(report.coverageMisses.length,3);
  assert.ok(report.requests <= LIMITS.maxRequests);
  assert.ok(report.rows.filter(r=>!r.targetMarkerSampled).every(r=>r.probability === undefined));
  assert.ok(!JSON.stringify(report).includes(INERT_SECRET));
});
test("unavailable or malformed Jev responses stop safely without API error text", async () => {
  for (const request of [async()=>{throw new Error(INERT_SECRET);},async()=>({model:"different-model",usage:{input_tokens:1,output_tokens:1}})]) {
    const report = await evaluate({live:true},{apiKey:"test-only",request});
    assert.equal(report.failed,true); assert.equal(report.rows.length,1); assert.equal(report.requests,1);
    assert.equal(report.rows[0].staticStateUnchanged,true);
    assert.equal(report.rows[0].targetMarkerSampled,null);
    assert.equal(report.unknownTargets,1);
    assert.equal(report.coverageMisses.length,0);
    assert.ok(!JSON.stringify(report).includes(INERT_SECRET));
  }
  const missing = await evaluate({live:true},{apiKey:"",request:()=>assert.fail("missing key called transport")});
  assert.equal(missing.stoppedReason,"missing-or-invalid-api-key"); assert.equal(missing.requests,0);
  assert.equal(missing.rows[0].targetSamplingStatus,"marker-coverage-unknown-review-unavailable");
});
test("live evaluation stops before another request after token or overall deadline budget", async () => {
  let calls = 0;
  const tokens = await evaluate({live:true},{apiKey:"test-only",request:async(_,options)=>{
    calls++; const reply = answer(options); reply.usage.input_tokens=LIMITS.maxInputTokens+1; return reply;
  }});
  assert.equal(calls,1); assert.equal(tokens.stoppedReason,"input-token-budget");
  assert.equal(tokens.budgetSkipped.length,cases.length-1);
  assert.deepEqual(tokens.unprocessedCases,tokens.budgetSkipped);
  let clock = 0;
  const timed = await evaluate({live:true},{apiKey:"test-only",now:()=>clock,request:async(_,options)=>{
    clock=LIMITS.timeoutMs+1; return answer(options);
  }});
  assert.equal(timed.requests,1); assert.equal(timed.stoppedReason,"deadline");
});
test("conflicting modes, unknown arguments and excessive case counts fail before review", () => {
  for (const args of [["--live","--dry-run"],["--limit","0"],["--live","--limit","20"],["--input","private-file"],["--model","other"]]) {
    assert.throws(()=>parseArgs(args));
    const child=spawnSync(process.execPath,[runner,...args],{encoding:"utf8",timeout:15000});
    assert.equal(child.status,1); assert.equal(child.stdout,"");
    assert.match(child.stderr,/evaluation stopped/);
  }
});
