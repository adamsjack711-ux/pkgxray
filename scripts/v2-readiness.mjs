// Read-only, maintainer-facing evidence scorecard. This validates attested
// measurements, not the truth/independence of external reviewers or datasets.
import fs from 'node:fs/promises';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const root = path.resolve(fileURLToPath(new URL('../', import.meta.url)));
const directory = path.join(root, 'ci/v2-readiness-v1');
const schedule = JSON.parse(await fs.readFile(path.join(directory, 'node-lts-schedule.json'), 'utf8')).releases;
const hash = bytes => crypto.createHash('sha256').update(bytes).digest('hex');
export async function contract() {
  const lock = JSON.parse(await fs.readFile(path.join(directory, 'frozen.sha256.json'), 'utf8'));
  for (const [file, expected] of Object.entries(lock)) {
    if (hash(await fs.readFile(path.join(directory, file))) !== expected) throw new Error('Frozen readiness contract changed; create a new version');
  }
  return JSON.parse(await fs.readFile(path.join(directory, 'contract.json'), 'utf8'));
}
function wilson(passed, total) {
  const z=1.95996398454,p=passed/total,a=1+z*z/total;
  const center=(p+z*z/(2*total))/a,spread=z*Math.sqrt(p*(1-p)/total+z*z/(4*total*total))/a;
  return [Math.max(0,center-spread),Math.min(1,center+spread)];
}
function fail(reason) { return { passed: false, reason }; }
export function assess(metric, record, sourceBuildId, now = Date.now()) {
  if (record?.sourceBuildId !== sourceBuildId) return fail('SOURCE_MISMATCH');
  if (metric.requiredEvidenceKind && record.evidenceKind !== metric.requiredEvidenceKind) return fail('EVIDENCE_KIND_MISMATCH');
  const observed=Date.parse(record.observedAt),expiry=Date.parse(record.validUntil);
  if(!Number.isFinite(observed)||!Number.isFinite(expiry)||observed>now||expiry<=now||expiry<=observed)return fail('STALE_EVIDENCE');
  const rows=record.rows;
  if (!Array.isArray(rows)||!rows.length||rows.some(r=>!r||typeof r.id!=='string'||!r.id||!Number.isFinite(r.value))||new Set(rows.map(r=>r.id)).size!==rows.length) return fail('INVALID_MEASUREMENT');
  if (metric.requiredEvidenceKind==='consenting-independent-users' && rows.some(r=>r.consent!==true||r.independent!==true)) return fail('INCOMPLETE_COVERAGE');
  if (rows.some(r=>(r.skipped!==undefined&&typeof r.skipped!=='boolean')||(r.unsupported!==undefined&&typeof r.unsupported!=='boolean'))) return fail('INVALID_MEASUREMENT');
  if (metric.requiredEvidenceKind==='consenting-independent-users'&&rows.some(r=>r.value!==0&&r.value!==1))return fail('INVALID_MEASUREMENT');
  if (rows.some(r=>r.skipped===true||r.unsupported===true)) return fail('SKIPPED_CASES');
  if (metric.requiredCaseScope && rows.some(r=>r.scope!==metric.requiredCaseScope)) return fail('INCOMPLETE_COVERAGE');
  if (metric.requiredEvidenceKind) {
    // These are signed-off provenance declarations, not proof of human identity.
    const p=record.provenance;
    if (!p||!Array.isArray(p.authors)||!p.authors.length||p.authors.some(a=>typeof a!=='string'||!a.trim())||!Array.isArray(p.reviewers)||!p.reviewers.length||p.reviewers.some(r=>typeof r!=='string'||!r.trim()||p.authors.includes(r))||!p.datasetSha256||!/^[a-f0-9]{64}$/.test(p.datasetSha256)) return fail('INCOMPLETE_COVERAGE');
  }
  if (rows.length < metric.minimumSamples || (metric.minimumTimingSamples && rows.length < metric.minimumTimingSamples)) return fail('INSUFFICIENT_SAMPLES');
  if (metric.minimumNegativeCases && rows.filter(r=>r.scope==='negative').length<metric.minimumNegativeCases) return fail('INCOMPLETE_COVERAGE');
  if (metric.requiredCleanRepeats) {
    const runs=new Map();
    for(const row of rows){if(typeof row.runId!=='string'||typeof row.caseId!=='string')return fail('INSUFFICIENT_REPEATS');if(!runs.has(row.runId))runs.set(row.runId,new Set());const cases=runs.get(row.runId);if(cases.has(row.caseId))return fail('INVALID_MEASUREMENT');cases.add(row.caseId);}
    if(runs.size<metric.requiredCleanRepeats)return fail('INSUFFICIENT_REPEATS');
    const sets=[...runs.values()].map(set=>JSON.stringify([...set].sort()));
    if(sets.some(s=>s!==sets[0]))return fail('INCOMPLETE_COVERAGE');
  }
  const groups=new Set(rows.flatMap(r=>[r.group,...(metric.maximumTaskSeconds&&Array.isArray(r.tasks)?r.tasks.map(t=>t.task):[])].filter(Boolean)));
  if(metric.requiredGroups?.some(g=>!groups.has(g)))return fail('INCOMPLETE_COVERAGE');
  if(metric.requiredCellCount){
    const nodes=record.maintainedNodeLts;
    if(!Array.isArray(nodes)||nodes.length!==2||new Set(nodes).size!==2||nodes.some(n=>{const release=schedule[`v${n}`];return typeof n!=='string'||!/^\d+$/.test(n)||String(Number(n))!==n||!release||Date.parse(release.lts)>now||Date.parse(release.end)<=now;}))return fail('INCOMPLETE_COVERAGE');
    const expected=new Set(['linux','darwin','win32'].flatMap(os=>nodes.flatMap(node=>['cold','warm'].map(cache=>`${os}/${node}/${cache}`))));
    if(expected.size!==metric.requiredCellCount)return fail('INCOMPLETE_COVERAGE');
    for(const row of rows){if(row.backend!=='native'||!['linux','darwin','win32'].includes(row.os)||!['cold','warm'].includes(row.cache)||typeof row.nodeLts!=='string'||!expected.delete(`${row.os}/${row.nodeLts}/${row.cache}`))return fail('INCOMPLETE_COVERAGE');}
    if(expected.size)return fail('INCOMPLETE_COVERAGE');
  }
  if(metric.minimumObservationDays){
    const from=Date.parse(record.observation?.start),to=Date.parse(record.observation?.end);
    if(!Number.isFinite(from)||!Number.isFinite(to)||to>now||to-from<metric.minimumObservationDays*86400000||record.observation?.complete!==true)return fail('INSUFFICIENT_OBSERVATION');
  }
  if(metric.workload&&(record.workload!==metric.workload||record.referenceMachine?.vcpus!==4||record.referenceMachine?.memoryGiB!==8))return fail('INCOMPLETE_COVERAGE');
  if(metric.requiredSeparateCoverageHolds && (!Number.isSafeInteger(record.separateCoverageHolds)||record.separateCoverageHolds<0))return fail('INCOMPLETE_COVERAGE');
  if(metric.quietCanaryNeverApproves && record.quietCanaryApprovals!==0)return fail('TARGET_NOT_MET');
  if(metric.unclassifiedNeverCalledUsers && record.unclassifiedLabel!=='unknown')return fail('TARGET_NOT_MET');
  if(metric.matchedVersionsPoliciesAndDates&&record.matchedVersionsPoliciesAndDates!==true)return fail('INCOMPLETE_COVERAGE');
  if(metric.confidenceIntervalsRequired){
    const intervals=record.comparisonIntervals;
    for(const [name,direction] of [['attack-recall-delta','higher'],['false-block-rate-delta','lower'],['approved-success-rate-delta','higher']]){
      const x=intervals?.[name];
      if(!Array.isArray(x)||x.length!==2||!x.every(v=>Number.isFinite(v)&&v>=-1&&v<=1)||x[0]>x[1])return fail('INCOMPLETE_COVERAGE');
      if(direction==='higher'?x[0]<0:x[1]>0)return fail('TARGET_NOT_MET');
    }
  }
  let values=rows.map(r=>r.value);
  if(metric.maximumTaskSeconds){
    values=rows.map(r=>Array.isArray(r.tasks)&&r.tasks.length===metric.requiredGroups.length&&new Set(r.tasks.map(t=>t.task)).size===metric.requiredGroups.length&&metric.requiredGroups.every(task=>r.tasks.some(t=>t.task===task&&t.unassisted===true&&Number.isFinite(t.seconds)&&t.seconds>=0&&t.seconds<=metric.maximumTaskSeconds))?1:0);
  }
  let value,numerator,denominator,interval;
  if(metric.unit==='fraction'){
    if(values.some(v=>v!==0&&v!==1))return fail('INVALID_MEASUREMENT');
    numerator=values.reduce((a,b)=>a+b,0);denominator=values.length;value=numerator/denominator;interval=wilson(numerator,denominator);
    if(metric.groupBy){const grouped=new Map();for(let i=0;i<rows.length;i++){const g=rows[i][metric.groupBy];if(typeof g!=='string'||!g)return fail('INCOMPLETE_COVERAGE');if(!grouped.has(g))grouped.set(g,[]);grouped.get(g).push(values[i]);}if([...grouped.values()].some(g=>g.length<25))return fail('INSUFFICIENT_SAMPLES');if([...grouped.values()].some(g=>g.reduce((a,b)=>a+b,0)/g.length<metric.minimum))return fail('TARGET_NOT_MET');}
  }else if(metric.unit==='count'){
    if(values.some(v=>!Number.isSafeInteger(v)||v<0))return fail('INVALID_MEASUREMENT');value=values.reduce((a,b)=>a+b,0);denominator=values.length;
  }else if(metric.unit==='milliseconds'){
    if(metric.paired){if(rows.some(r=>!Number.isFinite(r.baselineMs)||r.baselineMs<0||!Number.isFinite(r.candidateMs)||r.candidateMs<0))return fail('INVALID_MEASUREMENT');values=rows.map(r=>r.candidateMs-r.baselineMs);}else if(values.some(v=>v<0))return fail('INVALID_MEASUREMENT');
    value=[...values].sort((a,b)=>a-b)[Math.ceil(.95*values.length)-1];denominator=values.length;
  }else return fail('INVALID_MEASUREMENT');
  const passed=(metric.minimum===undefined||value>=metric.minimum)&&(metric.maximum===undefined||value<=metric.maximum);
  return {passed,reason:passed?'TARGET_MET':'TARGET_NOT_MET',value,numerator,denominator,confidenceInterval95:interval};
}
export async function readApprovedManifest(entry, metricId, approvedRoot = root) {
  const base=await fs.realpath(approvedRoot);
  if(typeof entry?.caseFile!=='string'||!entry.caseFile||!/^[a-f0-9]{64}$/.test(entry.sha256||''))throw new Error('Dataset not approved');
  const file=await fs.realpath(path.resolve(base,entry.caseFile));
  if(!file.startsWith(base+path.sep))throw new Error('Dataset outside approved root');
  const stat=await fs.stat(file);if(!stat.isFile()||stat.size>16*1024*1024)throw new Error('Invalid dataset');
  const bytes=await fs.readFile(file);if(hash(bytes)!==entry.sha256)throw new Error('Dataset digest mismatch');
  const data=JSON.parse(bytes);if(data.schemaVersion!==1||data.metricId!==metricId||!Array.isArray(data.cases))throw new Error('Invalid dataset scope');
  return data.cases;
}
export async function evaluate(index, { evidenceRoot, sourceBuildId, now, frozenContract, trustedCatalog } = {}) {
  if (typeof sourceBuildId!=='string'||!/^[a-f0-9]{64}$/.test(sourceBuildId)) throw new Error('Invalid source build identity');
  const c=frozenContract||await contract();const base=await fs.realpath(evidenceRoot);const seen=new Set();
  const catalogue=trustedCatalog||JSON.parse(await fs.readFile(path.join(directory,'approved-datasets.json'),'utf8')).datasets;
  if(!index||index.schemaVersion!==1||index.contractId!==c.contractId||!Array.isArray(index.metrics))throw new Error('Invalid readiness evidence index');
  for(const item of index.metrics){if(!item||typeof item.id!=='string'||seen.has(item.id)||!c.metrics.some(m=>m.id===item.id))throw new Error('Unknown or duplicate metric');seen.add(item.id);}
  const accuracyIds=['attack-recall','attack-category-recall','block-precision','benign-false-blocks','avoidable-review'];
  const populations=new Set(accuracyIds.map(id=>catalogue[id]?.datasetSha256).filter(Boolean));
  if(populations.size>1)throw new Error('Accuracy measurements must use the same reviewed population');
  const metrics=[];
  for(const metric of c.metrics){
    const item=index.metrics.find(m=>m.id===metric.id);let result;
    if(!item)result=fail('MISSING_EVIDENCE');
    else if(typeof item.artifact!=='string'||!item.artifact||typeof item.sha256!=='string'||!/^[a-f0-9]{64}$/.test(item.sha256))result=fail('INVALID_MEASUREMENT');
    else {
      const requested=path.resolve(base,item.artifact);let actual;
      if(requested!==base&&!requested.startsWith(base+path.sep))result=fail('ARTIFACT_OUTSIDE_ROOT');
      else {
        try{actual=await fs.realpath(requested);}catch{result=fail('ARTIFACT_MISSING');}
        if(actual&&!actual.startsWith(base+path.sep))result=fail('ARTIFACT_OUTSIDE_ROOT');
        if(!result){const stat=await fs.stat(actual);if(!stat.isFile()||stat.size>16*1024*1024)result=fail('INVALID_MEASUREMENT');else{const bytes=await fs.readFile(actual);if(hash(bytes)!==item.sha256)result=fail('ARTIFACT_DIGEST_MISMATCH');else{try{const record=JSON.parse(bytes);if(record.schemaVersion!==1||record.metricId!==metric.id)result=fail('INVALID_MEASUREMENT');
          else {
            const approved=catalogue[metric.id];let cases;
            if(!approved)result=fail('DATASET_NOT_APPROVED');
            else if(trustedCatalog)cases=approved.cases;
            else {try{cases=await readApprovedManifest(approved,metric.id);}catch{result=fail('DATASET_NOT_APPROVED');}}
            if(!result&&metric.requiredEvidenceKind&&(!/^[a-f0-9]{64}$/.test(approved.datasetSha256||'')||record.provenance?.datasetSha256!==approved.datasetSha256))result=fail('DATASET_NOT_APPROVED');
            if(!result){
              if(!Array.isArray(cases)||!cases.length||new Set(cases.map(r=>r.id)).size!==cases.length||!Array.isArray(record.rows)||record.rows.length!==cases.length)result=fail('INCOMPLETE_COVERAGE');
              else {const submitted=new Map(record.rows.map(r=>[r.id,r]));
                if(cases.some(expected=>!submitted.has(expected.id)||Object.entries(expected).some(([key,value])=>JSON.stringify(submitted.get(expected.id)[key])!==JSON.stringify(value))))result=fail('INCOMPLETE_COVERAGE');
                else result=assess(metric,record,sourceBuildId,now);
              }
            }
          }}catch{result=fail('INVALID_MEASUREMENT');}}}}
      }
    }
    metrics.push({id:metric.id,title:metric.title,...result});
  }
  return {schemaVersion:1,contractId:c.contractId,sourceBuildId,ready:metrics.every(m=>m.passed),passed:metrics.filter(m=>m.passed).length,total:metrics.length,metrics,
    limitation:'Hashes and numerical gates validate submitted measurements. Dataset labels, external comparisons, observation completeness and reviewer independence require separate maintainer review; this tool does not prove those declarations.'};
}
async function main(){
  const args=process.argv.slice(2);const release=args.length===1&&args[0]==='--for-release';
  if(release){const version=JSON.parse(await fs.readFile(path.join(root,'package.json'),'utf8')).version;if(Number(version.split('.')[0])<2){console.log('2.0 readiness gate: not applicable to1.x publication');return;}}
  if(!release&&(args.length!==1||args[0].startsWith('--')))throw new Error('Usage: node scripts/v2-readiness.mjs <evidence-index.json> | --for-release');
  const file=release?path.join(root,'validation/v2-engineering-reviewed-release-v4/evidence.json'):path.resolve(args[0]);
  let index;try{index=JSON.parse(await fs.readFile(file,'utf8'));}catch{index={schemaVersion:1,contractId:(await contract()).contractId,metrics:[]};}
  const report=await evaluate(index,{evidenceRoot:await fs.stat(path.dirname(file)).then(()=>path.dirname(file)).catch(()=>root),sourceBuildId:require('../src/artifact').BUILD_ID});
  console.log(JSON.stringify(report,null,2));if(!report.ready)process.exitCode=3;
}
if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url))main().catch(error=>{console.error(`Readiness refused: ${error.message}`);process.exitCode=3;});
