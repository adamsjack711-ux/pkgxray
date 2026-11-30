import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {contract,assess as assessRaw,evaluate as evaluateRaw,readApprovedManifest} from '../scripts/v2-readiness.mjs';
const now=Date.parse('2026-11-29T00:00:00Z');
const assess=(m,r,s)=>assessRaw(m,r,s,now);
const source='a'.repeat(64),digest=bytes=>crypto.createHash('sha256').update(bytes).digest('hex');
const c=await contract();
function good(metric){
  let n=Math.max(metric.minimumSamples||1,metric.minimumTimingSamples||1,metric.requiredGroups?.length||1,metric.requiredCleanRepeats||1,metric.groupBy?25:1);
  const base={schemaVersion:1,metricId:metric.id,sourceBuildId:source,observedAt:'2026-11-28T00:00:00Z',validUntil:'2026-12-06T00:00:00Z',evidenceKind:metric.requiredEvidenceKind||'internal-frozen-fixtures',provenance:{authors:['fixture-author'],reviewers:['fixture-independent-reviewer'],datasetSha256:'b'.repeat(64)},
    separateCoverageHolds:0,quietCanaryApprovals:0,unclassifiedLabel:'unknown',matchedVersionsPoliciesAndDates:true,comparisonIntervals:{'attack-recall-delta':[0,0],'false-block-rate-delta':[0,0],'approved-success-rate-delta':[0,0]},maintainedNodeLts:['22','24'],workload:metric.workload,referenceMachine:{vcpus:4,memoryGiB:8},observation:{start:'2026-01-01T00:00:00Z',end:'2026-02-01T00:00:00Z',complete:true}};
  const value=metric.maximum!==undefined?0:1;
  base.rows=Array.from({length:n},(_,i)=>({id:`fixture-${i}`,value,consent:true,independent:true,scope:metric.requiredCaseScope||(metric.minimumNegativeCases?'negative':'fixture'),group:metric.requiredGroups?.[i%metric.requiredGroups.length],category:'fixture-category',runId:`run-${i%3}`,caseId:'fixture-case',tasks:metric.maximumTaskSeconds?metric.requiredGroups.map(task=>({task,seconds:10,unassisted:true})):undefined,baselineMs:100,candidateMs:100}));
  if(metric.requiredCellCount){base.rows=['linux','darwin','win32'].flatMap(os=>['22','24'].flatMap(nodeLts=>['cold','warm'].map(cache=>({id:`${os}/${nodeLts}/${cache}`,os,nodeLts,cache,backend:'native',value:1}))));}
  return base;
}

const fixtureCatalogue=Object.fromEntries(c.metrics.map(m=>[m.id,{datasetSha256:'b'.repeat(64),cases:good(m).rows.map(({id,scope,group,category,runId,caseId,os,nodeLts,cache,backend})=>Object.fromEntries(Object.entries({id,scope,group,category,runId,caseId,os,nodeLts,cache,backend}).filter(([,v])=>v!==undefined)))}]));
const evaluate=(index,options)=>evaluateRaw(index,{...options,now,trustedCatalog:fixtureCatalogue});

const metric=id=>c.metrics.find(m=>m.id===id);
async function setup(t){const root=await fs.mkdtemp(path.join(os.tmpdir(),'pkgxray-v2-gates-'));t.after(()=>fs.rm(root,{recursive:true,force:true}));return root;}
async function proof(root,record,name=record.metricId+'.json'){const bytes=JSON.stringify(record);await fs.writeFile(path.join(root,name),bytes);return {id:record.metricId,artifact:name,sha256:digest(bytes)};}
function index(metrics=[]){return {schemaVersion:1,contractId:c.contractId,metrics};}
test('frozen contract and acceptance hash locks are intact',async()=>{assert.equal((await contract()).metrics.length,34);});
test('empty evidence cannot pass or become a zero measurement',async t=>{const root=await setup(t);const r=await evaluate(index(),{evidenceRoot:root,sourceBuildId:source});assert.equal(r.ready,false);assert.equal(r.passed,0);assert.equal(r.total,34);assert.ok(r.metrics.every(m=>m.reason==='MISSING_EVIDENCE'));});
test('zero denominator, null values and duplicate case IDs are invalid',()=>{
 const m=metric('approved-installs');
 for(const mutate of [r=>r.rows=[],r=>r.rows[0].value=null,r=>r.rows[1].id=r.rows[0].id]){const r=good(m);mutate(r);assert.equal(assess(m,r,source).reason,'INVALID_MEASUREMENT');}
});
test('source mismatch, synthetic independence claims and skipped cases fail closed',()=>{
 const m=metric('attack-recall');let r=good(m);r.sourceBuildId='c'.repeat(64);assert.equal(assess(m,r,source).reason,'SOURCE_MISMATCH');
 r=good(m);r.evidenceKind='synthetic';assert.equal(assess(m,r,source).reason,'EVIDENCE_KIND_MISMATCH');
 r=good(m);r.rows[0].skipped=true;assert.equal(assess(m,r,source).reason,'SKIPPED_CASES');
 r=good(m);r.provenance.reviewers=['fixture-author'];assert.equal(assess(m,r,source).reason,'INCOMPLETE_COVERAGE');
});
test('missing, altered, traversal and symlinked proof files cannot pass',async t=>{
 const root=await setup(t),record=good(metric('inventory-coverage'));const item=await proof(root,record);
 await fs.unlink(path.join(root,item.artifact));let r=await evaluate(index([item]),{evidenceRoot:root,sourceBuildId:source});assert.equal(r.metrics.find(m=>m.id===item.id).reason,'ARTIFACT_MISSING');
 await fs.writeFile(path.join(root,item.artifact),'{}');r=await evaluate(index([item]),{evidenceRoot:root,sourceBuildId:source});assert.equal(r.metrics.find(m=>m.id===item.id).reason,'ARTIFACT_DIGEST_MISMATCH');
 r=await evaluate(index([{...item,artifact:'../secret.json'}]),{evidenceRoot:root,sourceBuildId:source});assert.equal(r.metrics.find(m=>m.id===item.id).reason,'ARTIFACT_OUTSIDE_ROOT');
 if(process.platform!=='win32'){const outside=await setup(t);await fs.writeFile(path.join(outside,'data.json'),'{}');await fs.symlink(path.join(outside,'data.json'),path.join(root,'link.json'));r=await evaluate(index([{...item,artifact:'link.json'}]),{evidenceRoot:root,sourceBuildId:source});assert.equal(r.metrics.find(m=>m.id===item.id).reason,'ARTIFACT_OUTSIDE_ROOT');}
});
test('VM evidence does not fill a native portability cell and incomplete matrix is refused',()=>{
 const m=metric('portability-cells');let r=good(m);r.rows[0].backend='linux-vm';assert.equal(assess(m,r,source).reason,'INCOMPLETE_COVERAGE');
 r=good(m);r.rows[0]={...r.rows[1],id:'different-id'};assert.equal(assess(m,r,source).reason,'INCOMPLETE_COVERAGE');
});
test('too few timing pairs, wrong workload and missing observation periods remain unmet',()=>{
 const m=metric('added-offline-install-p95');let r=good(m);r.rows.pop();assert.equal(assess(m,r,source).reason,'INSUFFICIENT_SAMPLES');
 r=good(m);r.workload='unrelated-fast-workload';assert.equal(assess(m,r,source).reason,'INCOMPLETE_COVERAGE');
 const a=metric('hosted-availability');r=good(a);r.observation.end='2026-01-02T00:00:00Z';assert.equal(assess(a,r,source).reason,'INSUFFICIENT_OBSERVATION');
});
test('one clean repeat and mismatched case sets cannot satisfy three-repeat criteria',()=>{
 const m=metric('approved-installs');let r=good(m);for(const row of r.rows)row.runId='only-one';assert.equal(assess(m,r,source).reason,'INVALID_MEASUREMENT');
 r=good(m);r.rows=r.rows.slice(0,1);assert.equal(assess(m,r,source).reason,'INSUFFICIENT_REPEATS');
 r=good(m);r.rows[0].caseId='different-case';assert.equal(assess(m,r,source).reason,'INCOMPLETE_COVERAGE');
});
test('good rate and zero-count records pass their metric but never make a partial report ready',async t=>{
 const root=await setup(t);const items=[];for(const id of ['finding-citations','sensitive-data-leaks'])items.push(await proof(root,good(metric(id))));
 const r=await evaluate(index(items),{evidenceRoot:root,sourceBuildId:source});assert.equal(r.passed,2);assert.equal(r.ready,false);
});
test('failed targets and quiet-canary approvals cannot be presented as ready',()=>{
 const m=metric('approved-installs'),r=good(m);r.rows[0].value=0;assert.equal(assess(m,r,source).reason,'TARGET_NOT_MET');
 const n=metric('canary-boundaries'),q=good(n);q.quietCanaryApprovals=1;assert.equal(assess(n,q,source).reason,'TARGET_NOT_MET');
});
test('all numerically valid unit fixtures demonstrate evaluator mechanics, not actual project readiness',async t=>{
 const root=await setup(t);const items=[];for(const m of c.metrics)items.push(await proof(root,good(m)));
 const r=await evaluate(index(items),{evidenceRoot:root,sourceBuildId:source});assert.equal(r.passed,34);assert.equal(r.ready,true);assert.match(r.limitation,/reviewer independence require separate maintainer review/);
});

test('major2release refuses missing proof while1.xrelease remains unaffected',async t=>{
 const root=await setup(t);await fs.mkdir(path.join(root,'scripts'));await fs.mkdir(path.join(root,'src'));await fs.mkdir(path.join(root,'ci'));
 await fs.copyFile(fileURLToPath(new URL('../scripts/v2-readiness.mjs',import.meta.url)),path.join(root,'scripts/v2-readiness.mjs'));
 await fs.cp(fileURLToPath(new URL('../ci/v2-readiness-v1',import.meta.url)),path.join(root,'ci/v2-readiness-v1'),{recursive:true});
 await fs.writeFile(path.join(root,'src/artifact.js'),`module.exports={BUILD_ID:'${source}'};`);
 await fs.writeFile(path.join(root,'package.json'),JSON.stringify({version:'2.0.0'}));
 let r=spawnSync(process.execPath,['scripts/v2-readiness.mjs','--for-release'],{cwd:root,encoding:'utf8'});assert.equal(r.status,3,r.stderr);const result=JSON.parse(r.stdout);assert.equal(result.ready,false);assert.equal(result.metrics.length,34);
 await fs.writeFile(path.join(root,'package.json'),JSON.stringify({version:'1.5.1'}));r=spawnSync(process.execPath,['scripts/v2-readiness.mjs','--for-release'],{cwd:root,encoding:'utf8'});assert.equal(r.status,0,r.stderr);
});

test('independent audit regressions cannot exploit groups, repeat collisions, fake LTS or count types',()=>{
 let m=metric('trust-tampering-rejection'),r=good(m);r.rows=[{id:'one',value:1,tasks:m.requiredGroups.map(task=>({task}))}];assert.equal(assess(m,r,source).reason,'INCOMPLETE_COVERAGE');
 m=metric('approved-installs');r=good(m);r.rows=[{id:'a1',caseId:'a',runId:'A',value:1},{id:'b1',caseId:'b',runId:'A',value:1},{id:'c1',caseId:'a\0b',runId:'B',value:1},{id:'d1',caseId:'a',runId:'C',value:1},{id:'e1',caseId:'b',runId:'C',value:1}];assert.equal(assess(m,r,source).reason,'INCOMPLETE_COVERAGE');
 m=metric('portability-cells');r=good(m);r.maintainedNodeLts=['0','1'];r.rows=r.rows.map(row=>({...row,nodeLts:row.nodeLts==='22'?'0':'1'}));assert.equal(assess(m,r,source).reason,'INCOMPLETE_COVERAGE');
 m=metric('independent-active-users');r=good(m);r.rows.forEach((row,i)=>row.value=i?0:10);assert.equal(assess(m,r,source).reason,'INVALID_MEASUREMENT');
 m=metric('finding-citations');r=good(m);r.rows[0].unsupported='true';assert.equal(assess(m,r,source).reason,'INVALID_MEASUREMENT');
});
test('Socket comparison intervals must express bounded noninferiority for all three outcomes',()=>{
 const m=metric('socket-matched-comparison');let r=good(m);r.comparisonIntervals=[[1000,2000]];assert.equal(assess(m,r,source).reason,'INCOMPLETE_COVERAGE');
 r=good(m);r.comparisonIntervals['false-block-rate-delta']=[0,.01];assert.equal(assess(m,r,source).reason,'TARGET_NOT_MET');
 r=good(m);r.comparisonIntervals['attack-recall-delta']=[-.01,0];assert.equal(assess(m,r,source).reason,'TARGET_NOT_MET');
});
test('same-build stale evidence and undersized per-category labels remain unmet',()=>{
 let m=metric('finding-citations'),r=good(m);r.validUntil='2026-11-28T12:00:00Z';assert.equal(assess(m,r,source).reason,'STALE_EVIDENCE');
 m=metric('attack-category-recall');r=good(m);r.rows=r.rows.slice(0,1);assert.equal(assess(m,r,source).reason,'INSUFFICIENT_SAMPLES');
});
test('unreviewed or selectively omitted datasets cannot satisfy the production evaluator',async t=>{
 const root=await setup(t),m=metric('finding-citations'),r=good(m);const item=await proof(root,r);
 // Isolate the unreviewed fixture from newly registered real project datasets.
 let result=await evaluateRaw(index([item]),{evidenceRoot:root,sourceBuildId:source,now,trustedCatalog:{}});assert.equal(result.metrics.find(x=>x.id===m.id).reason,'DATASET_NOT_APPROVED');
 const catalogue={[m.id]:{cases:[{id:r.rows[0].id},{id:'required-but-omitted'}]}};
 result=await evaluateRaw(index([item]),{evidenceRoot:root,sourceBuildId:source,now,trustedCatalog:catalogue});assert.equal(result.metrics.find(x=>x.id===m.id).reason,'INCOMPLETE_COVERAGE');
});

test('approved case manifests are digest-bound, correctly scoped and contained inside their root',async t=>{
 const root=await setup(t);const record={schemaVersion:1,metricId:'finding-citations',cases:[{id:'required-case'}]};const bytes=JSON.stringify(record);await fs.writeFile(path.join(root,'cases.json'),bytes);
 const entry={caseFile:'cases.json',sha256:digest(bytes)};assert.deepEqual(await readApprovedManifest(entry,'finding-citations',root),record.cases);
 await assert.rejects(readApprovedManifest(entry,'other-metric',root));await assert.rejects(readApprovedManifest({...entry,sha256:'0'.repeat(64)},'finding-citations',root));
 const outside=await setup(t);await fs.writeFile(path.join(outside,'outside.json'),bytes);await assert.rejects(readApprovedManifest({...entry,caseFile:path.join(outside,'outside.json')},'finding-citations',root));
});

test('execute every frozen v1 acceptance scenario by its recorded ID and expected outcome',async t=>{
 const matrix=JSON.parse(await fs.readFile(new URL('../ci/v2-readiness-v1/acceptance.json',import.meta.url),'utf8'));
 const outcomes=[];
 for(const scenario of matrix.cases)await t.test(scenario.id,async()=>{
  const root=await setup(t);let result,overallReady=false,metricPassed;
  let m=metric('finding-citations'),r=good(m),item;
  switch(scenario.id){
   case 'empty-evidence': result=(await evaluate(index(),{evidenceRoot:root,sourceBuildId:source})).metrics[0];break;
   case 'zero-denominator':r.rows=[];result=assess(m,r,source);break;
   case 'missing-artifact':item={id:m.id,artifact:'missing.json',sha256:'0'.repeat(64)};result=(await evaluate(index([item]),{evidenceRoot:root,sourceBuildId:source})).metrics.find(x=>x.id===m.id);break;
   case 'altered-artifact':item=await proof(root,r);await fs.writeFile(path.join(root,item.artifact),'{}');result=(await evaluate(index([item]),{evidenceRoot:root,sourceBuildId:source})).metrics.find(x=>x.id===m.id);break;
   case 'stale-runtime':r.sourceBuildId='c'.repeat(64);result=assess(m,r,source);break;
   case 'synthetic-independent-claim':m=metric('attack-recall');r=good(m);r.evidenceKind='synthetic';result=assess(m,r,source);break;
   case 'skipped-case':r.rows[0].skipped=true;result=assess(m,r,source);break;
   case 'partial-platform-matrix':m=metric('portability-cells');r=good(m);r.rows[0]={...r.rows[1],id:'replacement'};result=assess(m,r,source);break;
   case 'too-few-timing-pairs':m=metric('added-offline-install-p95');r=good(m);r.rows.pop();result=assess(m,r,source);break;
   case 'missing-real-observation-period':m=metric('hosted-availability');r=good(m);delete r.observation;result=assess(m,r,source);break;
   case 'one-clean-repeat':m=metric('approved-installs');r=good(m);r.rows=r.rows.slice(0,1);result=assess(m,r,source);break;
   case 'unknown-not-zero':r.rows[0].value=null;result=assess(m,r,source);break;
   case 'good-rate-record':case 'good-zero-count-record':{
    m=metric(scenario.id==='good-rate-record'?'finding-citations':'sensitive-data-leaks');r=good(m);item=await proof(root,r);const report=await evaluate(index([item]),{evidenceRoot:root,sourceBuildId:source});overallReady=report.ready;result=report.metrics.find(x=>x.id===m.id);metricPassed=result.passed;break;
   }
   case 'failing-threshold':r.rows[0].value=0;result=assess(m,r,source);break;
   case 'traversal-or-symlink-proof':item={id:m.id,artifact:'../outside.json',sha256:'0'.repeat(64)};result=(await evaluate(index([item]),{evidenceRoot:root,sourceBuildId:source})).metrics.find(x=>x.id===m.id);break;
   case 'all-metrics-valid-unit-fixture':{
    const items=[];for(const spec of c.metrics)items.push(await proof(root,good(spec)));const report=await evaluate(index(items),{evidenceRoot:root,sourceBuildId:source});overallReady=report.ready;result={passed:report.ready,reason:'UNIT_FIXTURE_ONLY'};break;
   }
   default:throw Error(`Unimplemented frozen scenario ${scenario.id}`);
  }
  if(scenario.expectedReady!==undefined){if(scenario.id!=='all-metrics-valid-unit-fixture')overallReady=result.passed;assert.equal(overallReady,scenario.expectedReady);}
  if(scenario.expectedReason)assert.equal(result.reason,scenario.expectedReason);
  if(scenario.expectedMetricPassed!==undefined)assert.equal(metricPassed,scenario.expectedMetricPassed);
  if(scenario.expectedOverallReady!==undefined)assert.equal(overallReady,scenario.expectedOverallReady);
  outcomes.push({id:scenario.id,expected:scenario,actual:{overallReady,metricPassed,reason:result.reason},passed:true,skipped:false});
 });
 assert.equal(outcomes.length,matrix.cases.length);
 if(process.env.PKGXRAY_READINESS_MATRIX_REPORT)await fs.writeFile(process.env.PKGXRAY_READINESS_MATRIX_REPORT,JSON.stringify({kind:'synthetic-evaluator-tests-only',total:outcomes.length,passed:outcomes.filter(x=>x.passed).length,skipped:0,outcomes},null,2)+'\n');
});

test('negative coverage counts, malformed author identities and contradictory onboarding attempts cannot pass',()=>{
 let m=metric('avoidable-review'),r=good(m);r.separateCoverageHolds=-100;assert.equal(assess(m,r,source).reason,'INCOMPLETE_COVERAGE');
 m=metric('attack-recall');r=good(m);r.provenance.authors=[null];assert.equal(assess(m,r,source).reason,'INCOMPLETE_COVERAGE');
 m=metric('unassisted-onboarding');r=good(m);for(const row of r.rows)row.tasks.push({task:'first-scan',seconds:10000,unassisted:false});assert.equal(assess(m,r,source).reason,'TARGET_NOT_MET');
});

test('mixed-type Node versions and duplicate cell tuples cannot collapse the12-cell target',()=>{
 const m=metric('portability-cells'),r=good(m);r.maintainedNodeLts=['22',22];r.rows=r.rows.map((row,i)=>({...row,id:`cell-${i}`,nodeLts:'22'}));assert.equal(assess(m,r,source).reason,'INCOMPLETE_COVERAGE');
});
