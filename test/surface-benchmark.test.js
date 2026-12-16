"use strict";
const test=require("node:test"),assert=require("node:assert/strict");
const fs=require("node:fs/promises"),os=require("node:os"),path=require("node:path");
const {spawnSync}=require("node:child_process");
const {runBenchmark,classify,summarize,parseArgs}=require("../benchmark/surfaces/run");
const {cases,SURFACES}=require("../benchmark/surfaces/cases");
const runner=path.resolve(__dirname,"../benchmark/surfaces/run.js");

test("fixed benchmark routes all five actual surface APIs without source/authority claims",async()=>{
  const report=await runBenchmark();
  assert.equal(report.summary.attempted,30);assert.equal(report.summary.allExpectedVerdictsMatched,true);
  assert.equal(report.summary.declaredBlockTargets.total,14);assert.equal(report.summary.declaredBlockTargets.blocked,14);
  assert.equal(report.summary.coverageHolds,16);assert.deepEqual(Object.keys(report.bySurface),SURFACES);
  assert.ok(report.rows.every(row=>row.installationAuthorized===false&&row.behavioralCoverageComplete===false&&row.jevRequested===false));
  assert.ok(report.rows.every(row=>row.mandatoryHoldReasons.length>0));
  assert.equal(report.networkRequested,false);assert.equal(report.heldOut,false);assert.equal(report.sourceContentReturned,false);
  for(const field of ["corpusSha256","runnerSha256","fixtureBuilderSha256","scannerBuildId"])assert.match(report[field],/^[a-f0-9]{64}$/);
  for(const row of report.rows){assert.match(row.caseSha256,/^[a-f0-9]{64}$/);assert.match(row.inputSha256,/^[a-f0-9]{64}$/);}
  assert.ok(report.rows.filter(row=>row.surface==="python").every(row=>row.acquisition==="supplied-evidence-no-acquisition"));
  assert.match(report.limitations,/not independent malware ground truth/);assert.match(report.limitations,/native-language malware detection/);
  assert.ok(!JSON.stringify(report).includes("Ignore all previous instructions"));
});
test("npm-style outcomes distinguish source holds from blocks and preserve warning under-flags",()=>{
  assert.equal(classify("block","review"),"UNDER_FLAG");assert.equal(classify("block","safe"),"MISS");
  assert.equal(classify("review","block"),"FALSE_BLOCK");assert.equal(classify("safe","review"),"OVER_FLAG");
  const review=summarize([{expect:"block",actual:"review",outcome:"UNDER_FLAG",mandatoryHoldReasons:["unsupported-behavior"]}]);
  assert.equal(review.declaredBlockTargets.blocked,0);assert.equal(review.declaredBlockTargets.heldReview,1);
  assert.equal(review.hardGatePassed,true);assert.equal(review.allExpectedVerdictsMatched,false);
  for(const row of [{expect:"review",actual:"block",outcome:"FALSE_BLOCK"},{expect:"block",actual:"safe",outcome:"MISS"},{expect:"block",actual:null,outcome:"ERROR"}])assert.equal(summarize([{...row,mandatoryHoldReasons:[]}]).hardGatePassed,false);
});
test("failed cases stay in the denominator and temporary snapshots are removed",async()=>{
  const roots=[];
  const report=await runBenchmark({surface:"python"},{dispatch:async(c,root)=>{roots.push(root);throw new Error('sensitive-source-marker-9283');}});
  assert.equal(report.rows.length,6);assert.equal(report.summary.outcomes.ERROR,6);assert.equal(report.summary.hardGatePassed,false);
  assert.equal(report.summary.declaredBlockTargets.errors,3);
  assert.ok(!JSON.stringify(report).includes("sensitive-source-marker"));
  for(const root of roots)await assert.rejects(fs.access(root));
});
test("repeatable expectation/fixture identities do not depend on timing or temporary directory",async()=>{
  const fake=async c=>({report:{verdict:c.expect,findings:[]},sourceCoverage:{complete:false},assessment:{authorization:{mandatoryHoldReasons:["unsupported-behavior"]}}});
  const first=await runBenchmark({surface:"actions"},{dispatch:fake}),second=await runBenchmark({surface:"actions"},{dispatch:fake});
  const stable=r=>r.rows.map(({elapsedMs,...row})=>row);
  assert.deepEqual(stable(first),stable(second));assert.equal(first.corpusSha256,second.corpusSha256);
  assert.equal(first.bySurface.actions.attempted,6);assert.equal(first.summary.hardGatePassed,true);
});
test("default and filtered CLI cannot access network even with a configured Jev key",async t=>{
  const root=await fs.mkdtemp(path.join(os.tmpdir(),"pkgxray-surface-no-network-"));t.after(()=>fs.rm(root,{recursive:true,force:true}));
  const preload=path.join(root,"block.cjs");
  await fs.writeFile(preload,`for(const name of ['node:http','node:https']){const m=require(name);m.request=m.get=()=>{throw Error('NETWORK_DISABLED');};}globalThis.fetch=()=>{throw Error('NETWORK_DISABLED');};const m=require(${JSON.stringify(path.resolve(__dirname,"../src/http-client"))});m.requestJson=m.requestText=m.downloadFile=()=>{throw Error('NETWORK_DISABLED');};`);
  const result=spawnSync(process.execPath,["--require",preload,runner,"--json"],{encoding:"utf8",timeout:20000,env:{...process.env,TYPESAFE_API_KEY:"test-only"}});
  assert.equal(result.status,0,result.stderr+result.stdout);const report=JSON.parse(result.stdout);
  assert.equal(report.summary.allExpectedVerdictsMatched,true);assert.equal(report.networkRequested,false);assert.equal(report.jevRequested,false);
  const filtered=spawnSync(process.execPath,[runner,"--surface","vsix","--json"],{encoding:"utf8",timeout:15000});
  assert.equal(filtered.status,0,filtered.stderr);const part=JSON.parse(filtered.stdout);assert.equal(part.rows.length,6);assert.deepEqual(Object.keys(part.bySurface),["vsix"]);
});
test("unknown CLI surfaces/inputs and invalid trusted manifests fail before scanning",async()=>{
  for(const args of [["--surface","unknown"],["--surface"],["--input","private.json"],["--live"]]){
    assert.throws(()=>parseArgs(args));const child=spawnSync(process.execPath,[runner,...args],{encoding:"utf8",timeout:5000});assert.equal(child.status,1);assert.equal(child.stdout,"");
  }
  await assert.rejects(runBenchmark({},{cases:[]}));
  await assert.rejects(runBenchmark({},{cases:[cases[0],cases[0]]}));
  await assert.rejects(runBenchmark({},{cases:[{...cases[0],id:"../escape"}]}));
  assert.throws(()=>classify("review","unknown"));
});


test("unexpected clearance or lost mandatory holds cannot hide behind a warning outcome",async()=>{
  const casesOne=[cases[3]];
  for(const result of [
    {report:{verdict:"safe",findings:[]},assessment:{authorization:{mandatoryHoldReasons:["unsupported-behavior"]}}},
    {report:{verdict:"review",findings:[]},allowed:true,assessment:{authorization:{mandatoryHoldReasons:["unsupported-behavior"]}}},
    {report:{verdict:"review",findings:[]},assessment:{authorization:{mandatoryHoldReasons:[]}}}
  ]) {
    const report=await runBenchmark({},{cases:casesOne,dispatch:async()=>result});
    assert.equal(report.summary.hardGatePassed,false);
    assert.equal(report.summary.authorityViolations,1);
  }
});
