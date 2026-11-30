// Internal inert full-collector support. Never runs gh or contacts a provider.
import fs from 'node:fs/promises';
import path from 'node:path';
import crypto from 'node:crypto';
import {createRequire,syncBuiltinESMExports} from 'node:module';
import {fileURLToPath,pathToFileURL} from 'node:url';
const require=createRequire(import.meta.url),root=fileURLToPath(new URL('../../',import.meta.url));
const hash=b=>crypto.createHash('sha256').update(b).digest('hex');
const args=process.argv.slice(2);if(args.length!==4||args[0]!=='--component'||args[2]!=='--label'||!/^[a-zA-Z0-9_-]+$/.test(args[3]))throw Error('Explicit component and new label required');
const component=await fs.realpath(args[1]),file=path.join(component,'monitoring.mjs'),source=await fs.readFile(file);
const output=path.join(root,'validation/test-attribution-source-refresh-v1',args[3]);
try{await fs.lstat(output);throw Error('Refuse existing output');}catch(e){if(e.code!=='ENOENT')throw e;}
const contractPath=path.join(root,'ci/test-attribution-source-refresh-v1/collector-support-v1.json'),raw=await fs.readFile(contractPath);
if(hash(raw)!==(await fs.readFile(contractPath.replace('.json','.sha256'),'utf8')).trim().split(/\s+/)[0])throw Error('Frozen support changed');
const contract=JSON.parse(raw),OriginalDate=Date,startedAt=new Date().toISOString();
const commit=require('node:child_process').execFileSync('git',['-C',root,'rev-parse','HEAD'],{encoding:'utf8'}).trim();
let active,calls=[],externalIoAttempts=0;
const deny=()=>{externalIoAttempts++;throw Error('External IO forbidden');};
const cp=require('node:child_process');
for(const name of ['exec','execSync','execFileSync','spawn','spawnSync','fork'])cp[name]=deny;
cp.execFile=(cmd,argv,options,callback)=>{
 const done=(error,value)=>queueMicrotask(()=>callback(error,value===undefined?'':JSON.stringify(value),''));
 if(cmd!=='gh'||!Array.isArray(argv)||argv.length!==2||argv[0]!=='api'||!argv[1].startsWith('repos/adamsjack711-ux/pkgxray/')){externalIoAttempts++;return done(Error('Unexpected command'));}
 const route=argv[1].slice('repos/adamsjack711-ux/pkgxray/'.length);calls.push(route);
 if(route==='actions/workflows/public-mcp-live.yml/runs?per_page=100&created=%3E%3D2026-11-22')return active.apiError?done(Error('INERT_PROVIDER_ERROR_PRIVATE_MARKER')):done(null,{total_count:active.totalCount??1,workflow_runs:[{id:1,head_sha:'a'.repeat(40),status:'completed',conclusion:'success',run_attempt:1,run_started_at:'2026-11-23T12:00:00Z',updated_at:'2026-11-23T12:01:00Z',...active.run}]});
 const suffix='?ref='+'a'.repeat(40);
 if(route==='contents/services/public-mcp/test/smoke.mjs'+suffix)return done(null,{sha:active.smokeSha??'b49a96306d78a9da99151418d229c82b6d82caab'});
 if(route==='contents/.github/workflows/public-mcp-live.yml'+suffix)return done(null,{sha:active.workflowSha??'ed375b4a75b3d7041aabc4f6665041db7b88a583'});
 if(route==='contents/services/public-mcp/package.json'+suffix)return done(null,{encoding:'base64',content:Buffer.from(JSON.stringify({scripts:{'test:live':active.command??'node test/smoke.mjs https://mcp.pkgxray.ca/mcp --website https://pkgxray.ca/ --report reports/live.json'}})).toString('base64')});
 externalIoAttempts++;return done(Error('Unexpected route'));
};
cp.execFile[require('node:util').promisify.custom]=(...args)=>new Promise((resolve,reject)=>cp.execFile(...args,(error,stdout,stderr)=>error?reject(error):resolve({stdout,stderr})));
for(const module of ['node:http','node:https'])for(const name of ['request','get'])require(module)[name]=deny;
for(const name of ['connect','createConnection'])require('node:net')[name]=deny;
require('node:dgram').createSocket=deny;globalThis.fetch=deny;syncBuiltinESMExports();
globalThis.Date=class extends OriginalDate{constructor(...a){super(...(a.length?a:[contract.simulatedNow]));}static now(){return OriginalDate.parse(contract.simulatedNow);}};
const {monitoring}=await import(pathToFileURL(file).href),rows=[];
try{for(const item of contract.cases){active=structuredClone(item.setup);calls=[];let actual;try{const value=await monitoring();actual={status:'available',requests:value.requests,confirmedRuns:value.confirmedRuns,unclassifiedRuns:value.unclassifiedRuns,complete:value.complete,classification:value.classification};}catch{actual={status:'unavailable'};}
 rows.push({id:item.id,fixture:item.fixture,expected:item.expected,actual,mockedApiRoutes:[...calls],passed:JSON.stringify(actual)===JSON.stringify(item.expected)&&externalIoAttempts===0,skipped:false});}}
finally{globalThis.Date=OriginalDate;}
if(hash(await fs.readFile(file))!==hash(source))throw Error('Component changed');
const {BUILD_ID,computeBuildId}=require('../../src/artifact');if(computeBuildId(root)!==BUILD_ID)throw Error('CLI source mismatch');
const report={schemaVersion:1,scope:contract.scope,contractSha256:hash(raw),runnerSha256:hash(await fs.readFile(fileURLToPath(import.meta.url))),component,componentSha256:hash(source),sourceBuildId:BUILD_ID,launcherCommit:commit,simulatedNow:contract.simulatedNow,startedAt,completedAt:new OriginalDate().toISOString(),externalIoAttempts,total:rows.length,passed:rows.filter(r=>r.passed).length,failed:rows.filter(r=>!r.passed).length,skipped:0,rows};
await fs.mkdir(output,{recursive:true});await fs.writeFile(path.join(output,'results.json'),JSON.stringify(report,null,2)+'\n');console.log(JSON.stringify({total:report.total,passed:report.passed,failed:report.failed,skipped:0,externalIoAttempts,output}));if(report.failed)process.exitCode=1;
