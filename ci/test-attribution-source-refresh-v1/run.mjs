// Pure supplied-metadata fixture execution; live providers/credential CLIs forbidden.
import fs from 'node:fs/promises';
import path from 'node:path';
import crypto from 'node:crypto';
import {createRequire,syncBuiltinESMExports} from 'node:module';
import {pathToFileURL,fileURLToPath} from 'node:url';
const root=fileURLToPath(new URL('../../',import.meta.url)),require=createRequire(import.meta.url);
const hash=b=>crypto.createHash('sha256').update(b).digest('hex');
const args=process.argv.slice(2);if(args.length!==4||args[0]!=='--component'||args[2]!=='--label'||!/^[a-zA-Z0-9_-]+$/.test(args[3]))throw Error('Explicit component and new label required');
const component=await fs.realpath(path.resolve(args[1])),output=path.join(root,'validation/test-attribution-source-refresh-v1',args[3]);
try{await fs.lstat(output);throw Error('Refuse existing output');}catch(e){if(e.code!=='ENOENT')throw e;}
const contractPath=path.join(root,'ci/test-attribution-source-refresh-v1/contract-v1.json'),raw=await fs.readFile(contractPath),contract=JSON.parse(raw);if(hash(raw)!==(await fs.readFile(contractPath.replace('.json','.sha256'),'utf8')).trim().split(/\s+/)[0])throw Error('Frozen matrix changed');
const supplementPath=path.join(root,'ci/test-attribution-source-refresh-v1/supplement-v1.1.json'),supplementRaw=await fs.readFile(supplementPath),supplement=JSON.parse(supplementRaw);if(hash(supplementRaw)!==(await fs.readFile(supplementPath.replace('.json','.sha256'),'utf8')).trim().split(/\s+/)[0])throw Error('Frozen supplement changed');
const files=(await fs.readdir(component)).sort(),source={};for(const name of files){const st=await fs.lstat(path.join(component,name));if(!st.isFile()||st.isSymbolicLink())throw Error('Invalid component input');source[name]=hash(await fs.readFile(path.join(component,name)));}
const launcherCommit=require('node:child_process').execFileSync('git',['-C',root,'rev-parse','HEAD'],{encoding:'utf8'}).trim();
let ioAttempts=0;const forbidden=()=>{ioAttempts++;throw Error('External IO forbidden in classification fixtures');};
for(const module of ['node:child_process'])for(const name of ['exec','execSync','execFile','execFileSync','spawn','spawnSync','fork'])require(module)[name]=forbidden;
for(const module of ['node:http','node:https'])for(const name of ['request','get'])require(module)[name]=forbidden;
for(const name of ['connect','createConnection'])require('node:net')[name]=forbidden;
require('node:dgram').createSocket=forbidden;globalThis.fetch=forbidden;syncBuiltinESMExports();
const {summarize}=await import(pathToFileURL(path.join(component,'monitoring.mjs')).href);
const {BUILD_ID,computeBuildId}=require('../../src/artifact');const startedAt=new Date().toISOString(),rows=[];
for(const item of [...contract.cases,...supplement.cases]){const input=structuredClone(item.input),before=JSON.stringify(input);let actual;
 try{const value=summarize(input.runs,new Set(input.verified),input.window,input.complete);actual={status:'available',requests:value.requests,confirmedRuns:value.confirmedRuns,unclassifiedRuns:value.unclassifiedRuns,complete:value.complete,classification:value.classification};}
 catch{actual={status:'unavailable'};}
 const inputUnchanged=before===JSON.stringify(input);const passed=JSON.stringify(actual)===JSON.stringify(item.expected)&&inputUnchanged&&ioAttempts===0;
 rows.push({id:item.id,fixture:item.fixture,expected:item.expected,actual,inputUnchanged,ioAttempts,passed,skipped:false});
}
for(const[name,sha]of Object.entries(source))if(hash(await fs.readFile(path.join(component,name)))!==sha)throw Error('Component changed during execution');
if(computeBuildId(root)!==BUILD_ID)throw Error('CLI source changed during execution');
const markup=await fs.readFile(path.join(component,'index.html'),'utf8');
const unknownLabelVerified=/<p class="attribution-value unknown">Unclassified<\/p>/.test(markup)&&markup.includes('activity signals, not a count of people');
const report={schemaVersion:1,contractId:contract.contractId,contractSha256:hash(raw),supplementSha256:hash(supplementRaw),runnerSha256:hash(await fs.readFile(fileURLToPath(import.meta.url))),launcherCommit,provenanceGitReadBeforeIoGuard:true,sourceBuildId:BUILD_ID,component,componentFilesSha256:source,componentBuildSha256:hash(Buffer.from(JSON.stringify(source))),node:process.version,startedAt,completedAt:new Date().toISOString(),scope:contract.scope,total:rows.length,passed:rows.filter(r=>r.passed).length,failed:rows.filter(r=>!r.passed).length,skipped:0,externalIoAttempts:ioAttempts,unknownLabelVerified,unclassifiedLabel:unknownLabelVerified?'unknown':'unverified',rows};
await fs.mkdir(path.dirname(output),{recursive:true});await fs.mkdir(output);await fs.writeFile(path.join(output,'results.json'),JSON.stringify(report,null,2)+'\n');console.log(JSON.stringify({total:report.total,passed:report.passed,failed:report.failed,skipped:0,externalIoAttempts:ioAttempts,output}));if(report.passed!==report.total)process.exitCode=1;
