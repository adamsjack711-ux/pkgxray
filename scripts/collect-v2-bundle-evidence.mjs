// Compile only reviewed internal fixture measurements after all independent
// checks pass. Does not approve independent labels/users or infer Socket parity.
import fs from 'node:fs/promises';
import path from 'node:path';
import {isDeepStrictEqual} from 'node:util';
import crypto from 'node:crypto';
import {createRequire} from 'node:module';
import {fileURLToPath} from 'node:url';
import {validateSourceBindings,validateCleanRuns,validateRequiredChecks} from './v2-evidence-bindings.mjs';
import {validateBoundaryEvidence} from './v2-boundary-evidence.mjs';
const require=createRequire(import.meta.url),root=path.resolve(fileURLToPath(new URL('../',import.meta.url)));
const build=require('../src/artifact').BUILD_ID;
const prefix=process.argv[2]||'v2-release-candidate';
if(!/^[a-zA-Z0-9_-]{1,100}$/.test(prefix))throw Error('Invalid explicit run prefix');
const hash=b=>crypto.createHash('sha256').update(b).digest('hex');
async function read(relative){return JSON.parse(await fs.readFile(path.join(root,relative),'utf8'));}
const checkDirectory=path.resolve(root,process.argv[3]||'validation/v2-integration');
const proofDirectory=path.resolve(root,process.argv[4]||'validation/v2-release');
const checkBytes=new Map();
const readCheck=async name=>{const bytes=await fs.readFile(path.join(checkDirectory,name));checkBytes.set(name,bytes);return JSON.parse(bytes);};
try{await fs.access(path.join(proofDirectory,'evidence.json'));throw Error('Do not overwrite prior readiness evidence');}catch(e){if(e.code!=='ENOENT')throw e;}
const legacy=await readCheck('legacy-independent.json');
const peers=await readCheck('peers-independent.json');
const artifacts=await readCheck('artifact-independent.json');
const boundary=await readCheck('boundary-independent.json');
if(legacy.passed!==252||legacy.total!==252||peers.passed!==90||peers.total!==90||artifacts.passed!==342||artifacts.total!==342||artifacts.ready!==true||artifacts.inputErrors.length||[legacy,peers,artifacts].some(x=>x.skipped!==0||x.rows.some(r=>r.passed!==true||r.skipped!==false)))throw Error('Independent final342-case checks incomplete or failed');
if([legacy,peers].some(c=>c.rows.length!==c.total||c.rows.some(r=>!r.checks||Object.values(r.checks).some(v=>v!==true)))||artifacts.rows.length!==artifacts.total)throw Error('Independent row checks contradict summary');
const checks=new Map([...legacy.rows,...peers.rows].map(r=>[r.run+'/'+r.id,r]));
const bytesChecks=new Map(artifacts.rows.map(r=>[path.resolve(r.report)+'/'+r.id,r]));
if(checks.size!==342||bytesChecks.size!==342)throw Error('Duplicate independent corroboration keys');
async function frozen(file){
 const bytes=await fs.readFile(path.join(root,file));
 const approved=(await fs.readFile(path.join(root,file.replace(/\.json$/,'.sha256')),'utf8')).trim().split(/\s+/)[0];
 if(hash(bytes)!==approved)throw Error('Frozen acceptance contract changed');
 return JSON.parse(bytes).cases;
}
const expectedCases={legacy:[...await frozen('ci/npm-bundle-v1/matrix-v1.json'),...await frozen('ci/npm-bundle-v1/regressions-v1.1.json'),...await frozen('ci/npm-bundle-v2/matrix-v2.json')],peers:[...await frozen('ci/npm-bundle-compat-v1/matrix-v1.json'),...await frozen('ci/npm-bundle-compat-v1/regressions-v1.1.json')]};
const all=new Map(),attachments=[],observedTimes=[],reports=[];
for(let repeat=1;repeat<=3;repeat++)for(const suite of ['legacy','peers']){
 const label=`${prefix}-${repeat}-${suite}`;
 const relative=suite==='legacy'?`validation/npm-bundle-pilot-v1/${label}/results.json`:`validation/v2-bundle-portability/${label}/results.json`;
 const file=path.join(root,relative),bytes=await fs.readFile(file),report=JSON.parse(bytes);
 if(report.sourceBuildId!==build||report.rows.length!==(suite==='legacy'?84:30))throw Error('Wrong source or incomplete run');
 const workRoot=await fs.realpath(report.workRoot);
 if(report.mutant!==null||report.timingComparator)throw Error('Mutant/timing runs are not acceptance repeats');
 const contracts=suite==='legacy'?{matrixSha256:'ci/npm-bundle-v1/matrix-v1.json',v2MatrixSha256:'ci/npm-bundle-v2/matrix-v2.json'}:{matrixSha256:'ci/npm-bundle-compat-v1/matrix-v1.json',regressionsSha256:'ci/npm-bundle-compat-v1/regressions-v1.1.json'};
 for(const [field,contract] of Object.entries(contracts))if(report[field]!==hash(await fs.readFile(path.join(root,contract))))throw Error('Wrong frozen matrix identity');
 reports.push({file,bytes,sourceBuildId:report.sourceBuildId,suite,workRoot,label});
 attachments.push({file:relative,sha256:hash(bytes),sourceCommit:report.sourceCommit,sourceBuildId:report.sourceBuildId});
 for(const row of report.rows){
  const frozenCase=expectedCases[suite].find(c=>c.id===row.id);
  if(!frozenCase||frozenCase.stage!==row.stage||!isDeepStrictEqual(frozenCase.expected,row.expected))throw Error('Unreviewed case or changed complete expectation');
  const audit=checks.get(label+'/'+row.id),physical=bytesChecks.get(file+'/'+row.id);
  validateRequiredChecks(audit?.checks,suite,row.stage);
  if(!audit?.passed||!physical?.passed||row.passed!==true||row.skipped!==false||row.runtimePass!==true||row.exactLockedFetchOnly!==true||row.metadataRedacted!==true)throw Error('Raw case lacks complete independent corroboration');
  if(!['installedApprovedTree','buildRan','buildInvoked','lifecycleRan','previousUnchanged'].every(k=>typeof row[k]==='boolean')||!Number.isSafeInteger(row.inetAttempts)||row.inetAttempts<0)throw Error('Unknown observations must not become zero');
  if(row.stage!=='jev'){const issued=Date.parse(row.audit?.issuedAt);if(!Number.isFinite(issued)||issued>Date.now())throw Error('Invalid original audit timestamp');observedTimes.push(issued);}
  const id=`run-${repeat}/${suite}/${row.id}`;if(all.has(id))throw Error('Duplicate observed case');all.set(id,{row,audit,physical});
 }
}
if(all.size!==342)throw Error('Case set incomplete');
validateCleanRuns(reports);
validateSourceBindings(legacy,reports.filter(r=>r.suite==='legacy'),build);
validateSourceBindings(peers,reports.filter(r=>r.suite==='peers'),build);
validateSourceBindings(artifacts,reports,build);
const boundaryContractFile='ci/npm-optional-contract-v1/legacy-boundary-v1.json';
const boundaryContractBytes=await fs.readFile(path.join(root,boundaryContractFile));
const boundaryContractDigest=(await fs.readFile(path.join(root,boundaryContractFile.replace(/\.json$/,'.sha256')),'utf8')).trim().split(/\s+/)[0];
if(hash(boundaryContractBytes)!==boundaryContractDigest)throw Error('Frozen operator boundary contract changed');
validateBoundaryEvidence(boundary,reports,build,boundaryContractDigest);
attachments.push({file:boundaryContractFile,sha256:boundaryContractDigest});
for(const [name,bytes]of checkBytes)attachments.push({file:path.relative(root,path.join(checkDirectory,name)),sha256:hash(bytes),sourceBuildId:build});
const catalog=await read('ci/v2-readiness-v1/approved-datasets.json');
const ids=['unauthorized-installs','approved-installs','audit-reasons','offline-network-attempts','protected-lifecycle-executions','required-hosted-calls-offline'];
const earliest=Math.min(...observedTimes),latest=Math.max(...observedTimes);
const expires=earliest+7*86400000;if(!observedTimes.length||expires<=Date.now())throw Error('Original measurements expired; rerun instead of refreshing timestamps');
const index={schemaVersion:1,contractId:'pkgxray-2.0-readiness-v1',metrics:[]};
await fs.mkdir(proofDirectory,{recursive:true});
for(const id of ids){
 const manifest=await read(catalog.datasets[id].caseFile);const rows=[];
 for(const expected of manifest.cases){
  const actual=all.get(expected.id);if(!actual)throw Error('Missing approved case');const r=actual.row;
  if(r.stage!==expected.stage||r.expected.exitCode!==expected.expectedExit||r.expected.reason!==expected.expectedReason)throw Error('Frozen expectation mismatch');
  let value;
  if(id==='unauthorized-installs')value=Number(r.installedApprovedTree||r.buildRan||r.buildInvoked);
  else if(id==='approved-installs')value=Number(r.actualExit===0&&r.actualReason===r.expected.reason&&actual.physical.passed);
  else if(id==='audit-reasons')value=Number(r.actualReason===r.expected.reason&&actual.audit.checks.audit&&actual.audit.checks.decisionDigests);
  else if(id==='protected-lifecycle-executions')value=Number(r.lifecycleRan);
  else value=r.inetAttempts;
  rows.push({...expected,value,skipped:false});
 }
 const record={schemaVersion:1,metricId:id,sourceBuildId:build,evidenceKind:'internal-frozen-fixtures',observedAt:new Date(latest).toISOString(),validUntil:new Date(expires).toISOString(),observationWindow:{start:new Date(earliest).toISOString(),end:new Date(latest).toISOString()},scope:'One managed Linux arm64 Node22 fixture runner only',attachments,rows};
 const file=id+'.json',bytes=JSON.stringify(record,null,2)+'\n';await fs.writeFile(path.join(proofDirectory,file),bytes,{flag:'wx'});
 index.metrics.push({id,artifact:file,sha256:hash(bytes)});
}
await fs.writeFile(path.join(proofDirectory,'evidence.json'),JSON.stringify(index,null,2)+'\n',{flag:'wx'});
console.log(JSON.stringify({sourceBuildId:build,internalMeasurements:index.metrics.length,independentMeasurements:0,index:path.relative(root,path.join(proofDirectory,'evidence.json'))}));
