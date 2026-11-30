// Replays only inert local attribution suites, retaining actual phase provenance.
import fs from 'node:fs/promises';
import path from 'node:path';
import crypto from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {createRequire} from 'node:module';
import {fileURLToPath} from 'node:url';
const root=fileURLToPath(new URL('../../',import.meta.url)),require=createRequire(import.meta.url);
const {BUILD_ID,computeBuildId}=require('../../src/artifact');
const hash=b=>crypto.createHash('sha256').update(b).digest('hex');
const args=process.argv.slice(2);
if(args.length!==2||args[0]!=='--label'||!/^[a-zA-Z0-9_-]+$/.test(args[1]))throw Error('Explicit fresh cohort label required');
const label=args[1],directory=path.join(root,'validation/test-attribution-source-refresh-v1',label);
await fs.mkdir(directory); // Never overwrite evidence.
const component=path.join(root,'tools/usage-dashboard');
async function fingerprints(){const result={};for(const name of (await fs.readdir(component)).sort()){
 const p=path.join(component,name),s=await fs.lstat(p);if(!s.isFile()||s.isSymbolicLink())throw Error('Unsafe component');
 result[name]=hash(await fs.readFile(p));}return result;}
const componentFilesSha256=await fingerprints(),componentBuildSha256=hash(Buffer.from(JSON.stringify(componentFilesSha256)));
await fs.mkdir(path.join(directory,'component'));
for(const name of Object.keys(componentFilesSha256))await fs.copyFile(path.join(component,name),path.join(directory,'component',name));
const startedAt=new Date().toISOString(),phases=[];
const env={PATH:process.env.PATH,HOME:path.join(directory,'empty-home'),TMPDIR:process.env.TMPDIR||'/tmp',LANG:'C.UTF-8'};
await fs.mkdir(env.HOME);
const tests=Object.keys(componentFilesSha256).filter(name=>name.endsWith('.test.mjs')).map(name=>'tools/usage-dashboard/'+name);
const commands=[
 {id:'classifier',args:['ci/test-attribution-source-refresh-v1/run.mjs','--component','tools/usage-dashboard','--label',label+'-classifier'],total:26},
 {id:'collector',args:['ci/test-attribution-source-refresh-v1/run-collector-support.mjs','--component','tools/usage-dashboard','--label',label+'-collector'],total:12},
 {id:'support',args:['--test',...tests],total:14}
];
for(const command of commands){
 const before=new Date().toISOString(),sourceBefore=computeBuildId(root);
 const result=spawnSync(process.execPath,command.args,{cwd:root,env,encoding:null,timeout:60000,maxBuffer:4*1024*1024});
 const stdout=result.stdout||Buffer.alloc(0),stderr=result.stderr||Buffer.alloc(0);
 await fs.writeFile(path.join(directory,command.id+'.stdout'),stdout);await fs.writeFile(path.join(directory,command.id+'.stderr'),stderr);
 phases.push({id:command.id,command:[process.execPath,...command.args],cwd:root,expectedTotal:command.total,
  startedAt:before,completedAt:new Date().toISOString(),exitCode:result.status,signal:result.signal,error:result.error?.code||null,
  stdoutSha256:hash(stdout),stderrSha256:hash(stderr),sourceBefore,sourceAfter:computeBuildId(root)});
 if(result.status!==0||result.signal||result.error)break;
}
const componentStable=JSON.stringify(await fingerprints())===JSON.stringify(componentFilesSha256);
const passed=phases.length===3&&phases.every(p=>p.exitCode===0&&!p.signal&&!p.error&&p.sourceBefore===BUILD_ID&&p.sourceAfter===BUILD_ID)&&componentStable;
const manifest={schemaVersion:1,label,sourceBuildId:BUILD_ID,node:process.version,executorSha256:hash(await fs.readFile(fileURLToPath(import.meta.url))),
 startedAt,completedAt:new Date().toISOString(),componentFilesSha256,componentBuildSha256,componentStable,
 environmentKeys:Object.keys(env).sort(),realCredentialsProvided:false,phases,passed};
await fs.writeFile(path.join(directory,'phases.json'),JSON.stringify(manifest,null,2)+'\n');
console.log(JSON.stringify({label,passed,phases:phases.length,componentBuildSha256}));if(!passed)process.exitCode=1;
