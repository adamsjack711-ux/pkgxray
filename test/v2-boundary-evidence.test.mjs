import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import crypto from 'node:crypto';
import {REQUIRED_BOUNDARY_CHECKS,validateBoundaryEvidence as validate} from '../scripts/v2-boundary-evidence.mjs';
const build='a'.repeat(64),contract='c'.repeat(64),hash=b=>crypto.createHash('sha256').update(b).digest('hex');
const validateBoundaryEvidence=(boundary,reports,build)=>validate(boundary,reports,build,contract);
function fixture(){
 const reports=[];
 for(let n=1;n<=3;n++)for(const suite of ['legacy','peers']){
  const file=path.resolve('fixture',`${n}-${suite}`,'results.json');
  const rows=Array.from({length:suite==='legacy'?84:30},(_,i)=>({id:`case-${i}`}));
  const operations=rows.map(row=>({caseId:row.id,id:row.id,passed:true,removed:true,sourceOutsideWork:true,proofs:{before:{file:'/fixture/before.json',sha256:build},after:{file:'/fixture/after.json',sha256:build}}}));
  reports.push({file,sourceBuildId:build,bytes:Buffer.from(JSON.stringify({rows,infrastructureAdapter:{version:2},operatorBoundary:{passed:true,contractSha256:contract,operations}}))});
 }
 const rows=reports.flatMap(r=>JSON.parse(r.bytes).rows.map(c=>({report:r.file,id:c.id,passed:true,skipped:false,operations:1,checks:Object.fromEntries(REQUIRED_BOUNDARY_CHECKS.map(k=>[k,true]))})));
 return{reports,boundary:{sourceBuildId:build,passed:342,total:342,skipped:0,rows,sourceSnapshots:reports.map(r=>({report:r.file,sourceBuildId:build,reportSha256:hash(r.bytes),passed:true}))}};
}
test('complete independently bound342-case immutable-boundary proof is accepted',()=>{const{boundary,reports}=fixture();assert.equal(validateBoundaryEvidence(boundary,reports,build),true);});
test('missing or stale boundary cannot compile old provisional runtime flags',()=>{
 for(const change of [()=>undefined,b=>({...b,sourceBuildId:'b'.repeat(64)}),b=>({...b,rows:b.rows.slice(1)}),b=>({...b,skipped:1})]){const f=fixture();assert.throws(()=>validateBoundaryEvidence(change(f.boundary),f.reports,build));}
});
test('forged summary or missing mandatory per-case checks cannot pass',()=>{
 for(const change of [b=>b.rows[0].checks={},b=>delete b.rows[0].checks.writeAccessDenied,b=>b.rows[0].checks.chmodDenied=false,b=>b.rows[0].passed='true',b=>b.rows[0].skipped=true,b=>b.rows[0].operations=0]){const f=fixture();change(f.boundary);assert.throws(()=>validateBoundaryEvidence(f.boundary,f.reports,build));}
});
test('duplicate, unexpected and relative case bindings are rejected',()=>{
 for(const change of [b=>b.rows[1]={...b.rows[0]},b=>b.rows[0].id='unreviewed',b=>b.rows[0].report='relative/results.json']){const f=fixture();change(f.boundary);assert.throws(()=>validateBoundaryEvidence(f.boundary,f.reports,build));}
});
test('edited raw reports or duplicate source bindings invalidate boundary evidence',()=>{
 const f=fixture();f.reports[0].bytes=Buffer.concat([f.reports[0].bytes,Buffer.from('\n')]);assert.throws(()=>validateBoundaryEvidence(f.boundary,f.reports,build));
 const g=fixture();g.boundary.sourceSnapshots[1]={...g.boundary.sourceSnapshots[0]};assert.throws(()=>validateBoundaryEvidence(g.boundary,g.reports,build));
});
test('all-true forged boundary checks cannot upgrade provisional raw reports',()=>{
 const f=fixture(),raw=JSON.parse(f.reports[0].bytes);delete raw.operatorBoundary;raw.infrastructureAdapter.version=1;
 f.reports[0].bytes=Buffer.from(JSON.stringify(raw));f.boundary.sourceSnapshots[0].reportSha256=hash(f.reports[0].bytes);
 assert.throws(()=>validateBoundaryEvidence(f.boundary,f.reports,build),/Provisional/);
});
