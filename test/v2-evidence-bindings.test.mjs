import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import path from 'node:path';
import {validateSourceBindings,validateCleanRuns,validateRequiredChecks} from '../scripts/v2-evidence-bindings.mjs';

const build = 'a'.repeat(64);
function fixture() {
  const reports = ['one', 'two'].map(name => ({file: path.resolve('fixture', name, 'results.json'), sourceBuildId: build, bytes: Buffer.from(JSON.stringify({audit:{issuedAt:'2026-11-29T18:46:06.779Z'}}))}));
  const check = {sourceSnapshots: reports.map(r => ({report:r.file, sourceBuildId:build, passed:true, reportSha256:crypto.createHash('sha256').update(r.bytes).digest('hex')}))};
  return {reports, check};
}
test('exact report bytes and complete independent source set are accepted', () => {
  const {reports,check}=fixture();
  assert.equal(validateSourceBindings(check,reports,build),true);
});
test('mismatched independent build identity cannot compile evidence', () => {
  const {reports,check}=fixture();
  check.sourceSnapshots[0].sourceBuildId='0'.repeat(64);
  assert.throws(()=>validateSourceBindings(check,reports,build),/identity mismatch/);
});
test('editing only original audit timestamp after recheck cannot refresh evidence', () => {
  const {reports,check}=fixture();
  reports[0].bytes=Buffer.from(JSON.stringify({audit:{issuedAt:'2026-11-29T19:01:00.000Z'}}));
  assert.throws(()=>validateSourceBindings(check,reports,build),/bytes changed/);
});
test('missing, extra, duplicate, relative and failed bindings are refused', () => {
  for (const mutate of [c=>c.sourceSnapshots.pop(),c=>c.sourceSnapshots.push({...c.sourceSnapshots[0]}),c=>c.sourceSnapshots[1]={...c.sourceSnapshots[0]},c=>c.sourceSnapshots[0].report='relative/results.json',c=>c.sourceSnapshots[0].passed=false,c=>delete c.sourceSnapshots[0].reportSha256,c=>delete c.sourceSnapshots]) {
    const {reports,check}=fixture();mutate(check);
    assert.throws(()=>validateSourceBindings(check,reports,build));
  }
});
test('changing the raw runtime identity is refused even with an unchanged byte buffer', () => {
  const {reports,check}=fixture();reports[0].sourceBuildId='b'.repeat(64);
  assert.throws(()=>validateSourceBindings(check,reports,build),/identity mismatch/);
});
test('renaming one retained run cannot manufacture independent clean repetitions', () => {
  const reports = ['one','two','three'].map(label=>({label,workRoot:path.resolve('fixture',label+'-unique'),bytes:Buffer.from(label)}));
  assert.equal(validateCleanRuns(reports),true);
  reports[1].workRoot=reports[0].workRoot;
  assert.throws(()=>validateCleanRuns(reports),/distinct retained/);
});
test('duplicate raw report bytes and unlabelled run roots are refused', () => {
  const reports = ['one','two'].map(label=>({label,workRoot:path.resolve('fixture',label+'-unique'),bytes:Buffer.from('same report')}));
  assert.throws(()=>validateCleanRuns(reports),/distinct retained/);
  reports[1].bytes=Buffer.from('different');reports[1].workRoot=path.resolve('fixture','wrong-label');
  assert.throws(()=>validateCleanRuns(reports),/distinct retained/);
});
test('removing a required independent check never means it succeeded', () => {
  const common=['network','lifecycle','build','filesystem','runtime','exactLockedFetchOnly'];
  const decision=['audit','decisionDigests','artifactReasons','redaction'];
  for(const [suite,stage,keys] of [['legacy','prepare',[...common,...decision]],['legacy','jev',[...common,'advice']],['peers','install',[...common,...decision,'completeArtifactDecisions','authorizationCount','preflightNoFetch']]]) {
    const checks=Object.fromEntries(keys.map(k=>[k,true]));
    assert.equal(validateRequiredChecks(checks,suite,stage),true);
    for(const key of keys){const incomplete={...checks};delete incomplete[key];assert.throws(()=>validateRequiredChecks(incomplete,suite,stage),/mandatory check/);}
  }
});
test('empty or contradictory independent check objects are refused', () => {
  for(const checks of [{},null,{audit:true,decisionDigests:true},{network:false}])assert.throws(()=>validateRequiredChecks(checks,'legacy','install'));
  assert.throws(()=>validateRequiredChecks({},'unknown','install'));
});
