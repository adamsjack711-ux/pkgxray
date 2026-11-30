// Compile only reviewed internal fixture measurements after all independent
// checks pass. Does not approve independent labels/users or infer Socket parity.
import fs from 'node:fs/promises';
import path from 'node:path';
import {isDeepStrictEqual} from 'node:util';
import crypto from 'node:crypto';
import {createRequire} from 'node:module';
import {fileURLToPath} from 'node:url';
import {tracker} from './read-tracker.mjs';
import {validateSourceBindings,validateCleanRuns,validateRequiredChecks} from '../../scripts/v2-evidence-bindings.mjs';
import {validateBoundaryEvidence} from '../../scripts/v2-boundary-evidence.mjs';
const CODE_ROOT=path.resolve(fileURLToPath(new URL('../../',import.meta.url)));
const options={};for(let i=2;i<process.argv.length;i+=2){if(!['--storage-root','--runtime-root','--checks-directory','--output-directory','--readset-directory'].includes(process.argv[i])||!process.argv[i+1]||Object.hasOwn(options,process.argv[i]))throw Error('Explicit unique arguments required');options[process.argv[i]]=path.resolve(process.argv[i+1]);}if(Object.keys(options).length!==5)throw Error('All five explicit inputs required');
const root=options['--storage-root'],RUNTIME=options['--runtime-root'],prefix='citation-source',io=tracker([root,RUNTIME]),readFile=io.read,readdir=io.readdir;
async function actualBuild(selected){const names=['package.json'];async function walk(relative){for(const e of await readdir(path.join(selected,relative),{withFileTypes:true})){if(e.isSymbolicLink())throw Error('Runtime symlink');const n=relative+'/'+e.name;if(e.isDirectory())await walk(n);else if(e.isFile())names.push(n);}}for(const n of ['src','bin','components/compose/src','components/compose/bin'])await walk(n);names.push('components/compose/package.json','components/compose/LICENSE');const h=crypto.createHash('sha256');for(const n of names.sort()){const bytes=await readFile(path.join(selected,n));h.update(`${n}\0${bytes.length}\0`);h.update(bytes);}return h.digest('hex');}
const evaluation=JSON.parse(await readFile(path.join(root,'ci/source-base8-v1/evaluation-v1.json')));if(root!==evaluation.storageRoot||CODE_ROOT!==evaluation.launcherRoot||!evaluation.runtimeRootsAllowed.includes(RUNTIME))throw Error('Source/storage topology invalid');const build=await actualBuild(RUNTIME),storageBuild=await actualBuild(root);if(build!==evaluation.candidateBuildId||storageBuild!==evaluation.storageSourceBuildId)throw Error('Actual runtime/storage context mismatch');
const hash=b=>crypto.createHash('sha256').update(b).digest('hex');
async function read(relative){return JSON.parse(await readFile(path.join(root,relative),'utf8'));}
const checkDirectory=options['--checks-directory'];
const proofDirectory=options['--output-directory'];
const checkBytes=new Map();
const readCheck=async name=>{const bytes=await readFile(path.join(checkDirectory,name));checkBytes.set(name,bytes);return JSON.parse(bytes);};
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
 const bytes=await readFile(path.join(root,file));
 const approved=(await readFile(path.join(root,file.replace(/\.json$/,'.sha256')),'utf8')).trim().split(/\s+/)[0];
 if(hash(bytes)!==approved)throw Error('Frozen acceptance contract changed');
 return JSON.parse(bytes).cases;
}
const expectedCases={legacy:[...await frozen('ci/npm-bundle-v1/matrix-v1.json'),...await frozen('ci/npm-bundle-v1/regressions-v1.1.json'),...await frozen('ci/npm-bundle-v2/matrix-v2.json')],peers:[...await frozen('ci/npm-bundle-compat-v1/matrix-v1.json'),...await frozen('ci/npm-bundle-compat-v1/regressions-v1.1.json')]};
const all=new Map(),attachments=[],observedTimes=[],reports=[];
for(let repeat=1;repeat<=3;repeat++)for(const suite of ['legacy','peers']){
 const label=`${prefix}-${repeat}-${suite}`;
 const relative=suite==='legacy'?`validation/npm-bundle-pilot-v1/${label}/results.json`:`validation/v2-bundle-portability/${label}/results.json`;
 const file=path.join(root,relative),bytes=await readFile(file),report=JSON.parse(bytes);
 if(report.sourceBuildId!==build||report.rows.length!==(suite==='legacy'?84:30))throw Error('Wrong source or incomplete run');
 const workRoot=await fs.realpath(report.workRoot);
 if(report.mutant!==null||report.timingComparator)throw Error('Mutant/timing runs are not acceptance repeats');
 const contracts=suite==='legacy'?{matrixSha256:'ci/npm-bundle-v1/matrix-v1.json',v2MatrixSha256:'ci/npm-bundle-v2/matrix-v2.json'}:{matrixSha256:'ci/npm-bundle-compat-v1/matrix-v1.json',regressionsSha256:'ci/npm-bundle-compat-v1/regressions-v1.1.json'};
 for(const [field,contract] of Object.entries(contracts))if(report[field]!==hash(await readFile(path.join(root,contract))))throw Error('Wrong frozen matrix identity');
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
const boundaryContractBytes=await readFile(path.join(root,boundaryContractFile));
const boundaryContractDigest=(await readFile(path.join(root,boundaryContractFile.replace(/\.json$/,'.sha256')),'utf8')).trim().split(/\s+/)[0];
if(hash(boundaryContractBytes)!==boundaryContractDigest)throw Error('Frozen operator boundary contract changed');
validateBoundaryEvidence(boundary,reports,build,boundaryContractDigest);
attachments.push({file:boundaryContractFile,sha256:boundaryContractDigest});
for(const [name,bytes]of checkBytes)attachments.push({file:path.relative(root,path.join(checkDirectory,name)),sha256:hash(bytes),sourceBuildId:build});
const catalog={datasets:Object.fromEntries(Object.keys(evaluation.originalSixMetricPopulations).map(id=>[id,{caseFile:'ci/source-base8-v1/'+id+'-expected-v1.json'}]))};
const ids=['unauthorized-installs','approved-installs','audit-reasons','offline-network-attempts','protected-lifecycle-executions','required-hosted-calls-offline'];
const earliest=Math.min(...observedTimes),latest=Math.max(...observedTimes);
const expires=earliest+7*86400000;if(!observedTimes.length||expires<=Date.now())throw Error('Original measurements expired; rerun instead of refreshing timestamps');
const index={schemaVersion:1,contractId:'pkgxray-2.0-readiness-v1',metrics:[]};
if(await actualBuild(RUNTIME)!==build||await actualBuild(root)!==storageBuild)throw Error('Runtime/storage changed');await io.end();await io.publish(options['--readset-directory']);await fs.mkdir(proofDirectory,{recursive:true});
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
 const record={schemaVersion:1,metricId:id,sourceBuildId:build,evidenceKind:'internal-frozen-fixtures',observedAt:new Date(latest).toISOString(),validUntil:new Date(expires).toISOString(),observationWindow:{start:new Date(earliest).toISOString(),end:new Date(latest).toISOString()},scope:'One managed Linux arm64 Node22 fixture runner only',datasetApproved:false,readinessGateClaim:false,storageRoot:root,storageSourceBuildId:storageBuild,selectedRuntimeRoot:RUNTIME,rootRoles:'Original STABLE captures; independent selected runtime04a5, no old authority transferred',attachments,rows};
 const file=id+'.json',bytes=JSON.stringify(record,null,2)+'\n';await fs.writeFile(path.join(proofDirectory,file),bytes,{flag:'wx'});
 index.metrics.push({id,artifact:file,sha256:hash(bytes)});
}
await fs.writeFile(path.join(proofDirectory,'evidence.json'),JSON.stringify(index,null,2)+'\n',{flag:'wx'});
console.log(JSON.stringify({sourceBuildId:build,internalMeasurements:index.metrics.length,independentMeasurements:0,index:path.relative(root,path.join(proofDirectory,'evidence.json'))}));

await io.end();if(await actualBuild(RUNTIME)!==build||await actualBuild(root)!==storageBuild)throw Error('Runtime/storage changed before final write');
