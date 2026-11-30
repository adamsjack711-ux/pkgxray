#!/usr/bin/env node
'use strict';
// Delegate unchanged trusted builder; only its verified Docker build gains the
// explicit Linux-VM host-network bootstrap workaround. Never executes samples.
const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto'),cp=require('node:child_process'),util=require('node:util');
const root=path.resolve(__dirname,'../..'),output=path.resolve(process.argv[2]);
if(fs.existsSync(output))throw Error('Refuse existing preparation output');fs.mkdirSync(output,{recursive:true,mode:0o700});
const matrix=JSON.parse(fs.readFileSync(path.join(__dirname,'matrix-v1.json'))),hash=b=>crypto.createHash('sha256').update(b).digest('hex');
const original=cp.execFile,records=[];let sequence=0;
function wrapped(file,args,options,callback){
 if(typeof options==='function'){callback=options;options={};}
 if(file!=='docker')throw Error('Unexpected trusted builder executable');
 const prior=[...args],build=args.indexOf('build');let contextFiles=null;
 if(build>=0){
  const context=args.at(-1),tail=['--platform','linux/arm64','--build-arg','TARGETARCH=arm64','-f',path.join(context,'services/local-vm/Dockerfile'),'-t','pkgxray-vm-assets:local',context];
  if(JSON.stringify(args.slice(build+1))!==JSON.stringify(tail)||!args.includes(matrix.host.dockerEndpoint))throw Error('Unexpected Docker build arguments/endpoint');
  contextFiles=[];function walk(dir){for(const entry of fs.readdirSync(dir,{withFileTypes:true})){const p=path.join(dir,entry.name);if(entry.isDirectory())walk(p);else if(entry.isFile())contextFiles.push({file:path.relative(context,p),sha256:hash(fs.readFileSync(p))});else throw Error('Unsafe build context');}}walk(context);
  const expected=matrix.trustedPrep.contextFiles.map(x=>({file:x.file,sha256:x.sha256}));if(JSON.stringify(contextFiles.sort((a,b)=>a.file.localeCompare(b.file)))!==JSON.stringify(expected.sort((a,b)=>a.file.localeCompare(b.file))))throw Error('Trusted five-file context changed');
  args=[...args.slice(0,build+1),'--network=host',...args.slice(build+1)];
 }
 const number=String(++sequence).padStart(2,'0'),stdoutFile=path.join(output,number+'.stdout'),stderrFile=path.join(output,number+'.stderr');
 const out=fs.openSync(stdoutFile,'wx',0o600),err=fs.openSync(stderrFile,'wx',0o600),startedAt=new Date().toISOString();
 return original(file,args,options,(error,stdout,stderr)=>{
  fs.closeSync(out);fs.closeSync(err);records.push({number,originalArgs:prior,actualArgs:args,contextFiles,startedAt,completedAt:new Date().toISOString(),exit:error?.code??0,signal:error?.signal??null,stdout:path.basename(stdoutFile),stdoutSha256:hash(fs.readFileSync(stdoutFile)),stderr:path.basename(stderrFile),stderrSha256:hash(fs.readFileSync(stderrFile)),environment:'Not serialized: no real credential values recorded.'});
  fs.writeFileSync(path.join(output,'commands.json'),JSON.stringify(records,null,2)+'\n');callback(error,stdout,stderr);
 }).on('spawn',function(){this.stdout?.on('data',chunk=>fs.writeSync(out,chunk));this.stderr?.on('data',chunk=>fs.writeSync(err,chunk));});
}
wrapped[util.promisify.custom]=function(...args){let child;const promise=new Promise((resolve,reject)=>{child=wrapped(...args,(error,stdout,stderr)=>{if(error){error.stdout=stdout;error.stderr=stderr;reject(error);}else resolve({stdout,stderr});});});promise.child=child;return promise;};
cp.execFile=wrapped;
const start=new Date().toISOString();
require(path.join(root,'services/local-vm/build.cjs')).buildVm().then(()=>{
 fs.writeFileSync(path.join(output,'result.json'),JSON.stringify({schemaVersion:1,startedAt:start,completedAt:new Date().toISOString(),passed:true,sampleExecution:false,scope:'Trusted OS preparation only; Docker Linux-VM host networking, never sample networking.',instrumenterSha256:hash(fs.readFileSync(__filename)),matrixSha256:hash(fs.readFileSync(path.join(__dirname,'matrix-v1.json')))},null,2)+'\n');
}).catch(error=>{fs.writeFileSync(path.join(output,'result.json'),JSON.stringify({schemaVersion:1,startedAt:start,completedAt:new Date().toISOString(),passed:false,error:error.message,sampleExecution:false},null,2)+'\n');console.error(error.message);process.exitCode=1;});
