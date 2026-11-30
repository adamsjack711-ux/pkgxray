#!/usr/bin/env node
'use strict';
// Retain actual observations while delegating every guest run and preserving
// the complete existing smoke scenario/check population. No fabricated result.
const fs=require('node:fs'),fsp=fs.promises,path=require('node:path'),os=require('node:os'),crypto=require('node:crypto'),assert=require('node:assert/strict'),cp=require('node:child_process'),{pathToFileURL}=require('node:url');
const repo=path.resolve(__dirname,'../..'),source=path.resolve(process.argv[2]),label=process.argv[3];
const validateOnly=process.argv[4]==='--validate-only';
assert.match(label,validateOnly?/^instrumenter-validation$/:/^(?:baseline-diagnostic|candidate-diagnostic|candidate-final-[123])$/);
const matrixFile=path.join(__dirname,'matrix-v1.json'),matrix=JSON.parse(fs.readFileSync(matrixFile)),hash=b=>crypto.createHash('sha256').update(b).digest('hex');
const expected=label.startsWith('baseline')?matrix.baseline:matrix.candidate;
const artifact=require(path.join(source,'src/artifact.js')),config=require(path.join(source,'src/config.js')).DEFAULTS;
assert.equal(artifact.computeBuildId(source),expected.sourceBuildId);
for(const entry of matrix.sources)assert.equal(hash(fs.readFileSync(path.join(source,entry.file))),entry.sha256);
assert.equal(hash(fs.readFileSync(matrixFile)),fs.readFileSync(path.join(__dirname,'matrix-v1.sha256'),'utf8').split(/\s+/)[0]);
const evidence=path.join(repo,'validation/qemu-source-refresh-v1/runs',label),fixtures=path.join(os.homedir(),'.cache/pkgxray/qemu-source-refresh-v1/runs',label);
assert.equal(fs.existsSync(evidence),false);assert.equal(fs.existsSync(fixtures),false);fs.mkdirSync(evidence,{recursive:true,mode:0o700});fs.mkdirSync(fixtures,{recursive:true,mode:0o700});
process.env.COPYFILE_DISABLE='1';process.env.PKGXRAY_JEV_ENABLED='0';process.env.PATH='/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin';
const originalSpawn=cp.spawn;let active;const runs=[],launches=[];
cp.spawn=function(command,args,options){
 if(!path.basename(command).startsWith('qemu-system-'))return originalSpawn.call(this,command,args,options);
 assert(active,'QEMU outside declared scenario');assert.equal(command,'qemu-system-aarch64');
 assert.equal(fs.realpathSync('/opt/homebrew/bin/qemu-system-aarch64'),matrix.host.qemuPath);assert.equal(hash(fs.readFileSync(matrix.host.qemuPath)),matrix.host.qemuSha256);
 assert(args.includes('-no-user-config')&&args.includes('-nodefaults'));assert.equal(args[args.indexOf('-nic')+1],'none');assert.equal(args[args.indexOf('-monitor')+1],'none');assert.equal(args[args.indexOf('-accel')+1],'hvf');
 assert(!args.some(x=>/^-?(?:fsdev|virtfs|qmp|vnc|netdev|drive|daemonize)$/.test(x)));
 assert.deepEqual(Object.keys(options.env).sort(),['HOME','LANG','PATH','TMPDIR']);assert.equal(options.env.PKGXRAY_VM_HOST_SECRET,undefined);
 const launch={scenario:active.name,command,args,environmentKeys:Object.keys(options.env),startedAt:new Date().toISOString(),spawned:false,closed:false};
 const blocks=[];for(let i=0;i<args.length;i++)if(args[i]==='-blockdev')blocks.push(JSON.parse(args[i+1]));assert.equal(blocks.length,2);for(const b of blocks)assert.equal(b['read-only'],true);
 const input=blocks.find(b=>b['node-name']==='input');assert(input);const raw=fs.readFileSync(input.file.filename);fs.writeFileSync(path.join(active.directory,'input.raw'),raw,{mode:0o400,flag:'wx'});launch.inputRawSha256=hash(raw);
 const stdout=fs.openSync(path.join(active.directory,'qemu.stdout'),'wx',0o600),stderr=fs.openSync(path.join(active.directory,'qemu.stderr'),'wx',0o600);let recorded=0,total=0;
 const child=originalSpawn.call(this,command,args,options);launch.pid=child.pid;launches.push(launch);active.launch=launch;
 const retain=(fd,chunk)=>{total+=chunk.length;const bytes=chunk.subarray(0,Math.max(0,1024*1024-recorded));if(bytes.length){fs.writeSync(fd,bytes);recorded+=bytes.length;}};
 child.stdout.on('data',b=>retain(stdout,b));child.stderr.on('data',b=>retain(stderr,b));
 child.on('spawn',()=>{launch.spawned=true;});child.on('error',e=>{launch.error=e.message;});child.on('close',(code,signal)=>{fs.closeSync(stdout);fs.closeSync(stderr);Object.assign(launch,{closed:true,completedAt:new Date().toISOString(),code,signal,totalOutputBytes:total,retainedOutputBytes:recorded,truncated:total>recorded});try{process.kill(child.pid,0);launch.pidAbsent=false;}catch(e){launch.pidAbsent=e.code==='ESRCH';}});
 return child;
};
const vm=require(path.join(source,'src/local-vm-sandbox.js')),actualVm=vm.runLocalVm;
vm.runLocalVm=async function(options){
 assert.equal(options.scannerBuildId,expected.sourceBuildId);assert.equal(options.policySha256,artifact.fingerprint(config));
 const fixtureName=path.basename(options.archivePath,'.tgz'),name=fixtureName==='linked'?'unsafe-archive':fixtureName,definition=matrix.cases.find(x=>x.name===name);assert(definition,'Undeclared VM fixture');
 const directory=path.join(evidence,definition.id+'-'+name);fs.mkdirSync(directory,{mode:0o700});const archive=fs.readFileSync(options.archivePath);assert.equal(hash(archive),options.artifactSha256);fs.writeFileSync(path.join(directory,'artifact.tgz'),archive,{mode:0o400,flag:'wx'});
 const row={id:definition.id,name,boundaryEligible:definition.boundaryEligible,startedAt:new Date().toISOString(),artifactSha256:options.artifactSha256,directory,scannerBuildId:options.scannerBuildId,policySha256:options.policySha256,profile:options.profile||'developer',requestedTimeoutMs:options.timeoutMs??null};runs.push(row);active={name,directory};
 try{row.behavioral=await actualVm(options);assert.equal(row.behavioral.vmEvidence.scannerBuildId,expected.sourceBuildId);return row.behavioral;}
 catch(e){row.error=e.message;throw e;}
 finally{row.completedAt=new Date().toISOString();row.launch=active.launch||null;row.cleanupCache=(await fsp.readdir(vm.CACHE)).every(n=>!n.startsWith('run-')&&n!=='active.lock');active=null;fs.writeFileSync(path.join(directory,'observation.json'),JSON.stringify(row,null,2)+'\n');}
};
function replaceOnce(text,before,after){assert.equal(text.split(before).length,2,'Original harness shape changed');return text.replace(before,after);}
const originalFile=path.join(source,'services/local-vm/test-smoke.mjs'),original=fs.readFileSync(originalFile,'utf8');let code=original;
for(const relative of ['../resolver-worker/test/fixture.mjs','../resolver-worker/test/security-scenarios.mjs','./security-scenarios.mjs'])code=replaceOnce(code,`from '${relative}'`,`from '${pathToFileURL(path.resolve(path.dirname(originalFile),relative)).href}'`);
code=replaceOnce(code,'createRequire(import.meta.url)',`createRequire(${JSON.stringify(pathToFileURL(originalFile).href)})`);
code=replaceOnce(code,"const root=await fs.mkdtemp(path.join(os.tmpdir(),'pkgxray-vm-fixtures-'));",`const root=${JSON.stringify(fixtures)};`);
code=replaceOnce(code,"scannerBuildId:'b'.repeat(64),policySha256:'c'.repeat(64)",`scannerBuildId:${JSON.stringify(expected.sourceBuildId)},policySha256:${JSON.stringify(artifact.fingerprint(config))}`);
code=replaceOnce(code,'await fs.rm(root,{recursive:true,force:true});',"await fs.writeFile(path.join(root,'harness-finally.json'),JSON.stringify({fixtureInputsRetained:true}));");
require(path.join(repo,'src/vendor/acorn/acorn')).parse(code,{ecmaVersion:'latest',sourceType:'module'});
const metadata={schemaVersion:1,nodeVersion:process.version,platform:process.platform,arch:process.arch,label,sourceRoot:source,expectedSourceCommit:expected.commit,sourceBuildId:expected.sourceBuildId,policySha256:artifact.fingerprint(config),matrixSha256:hash(fs.readFileSync(matrixFile)),instrumenterSha256:hash(fs.readFileSync(__filename)),originalHarnessSha256:hash(Buffer.from(original)),transformedHarnessSha256:hash(Buffer.from(code)),fixtureRoot:fixtures,startedAt:new Date().toISOString(),scope:matrix.scope};
if(validateOnly){assert.equal(runs.length,0);fs.rmSync(evidence,{recursive:true});fs.rmSync(fixtures,{recursive:true});console.log(JSON.stringify({validated:true,actualVmExecutions:0,originalHarnessSha256:metadata.originalHarnessSha256,transformedHarnessSha256:metadata.transformedHarnessSha256,sourceBuildId:metadata.sourceBuildId}));process.exit(0);}
fs.writeFileSync(path.join(evidence,'execution-start.json'),JSON.stringify(metadata,null,2)+'\n');process.argv=[process.execPath,originalFile];
(async()=>{
 let error,quiet;
 try{
  await import('data:text/javascript;base64,'+Buffer.from(code).toString('base64'));
  assert.deepEqual(runs.map(r=>r.name),matrix.cases.map(c=>c.name));assert.equal(runs.length,25);assert(runs.every(r=>r.cleanupCache&&r.launch?.closed&&r.launch?.pidAbsent));
  const benign=runs.find(r=>r.name==='benign');assert.equal(benign.behavioral.verdict,'not-observed');
  const feed={schemaVersion:1,issuedAt:new Date(Date.now()-1000).toISOString(),validUntil:new Date(Date.now()+3600000).toISOString(),packages:{'resolver-benign@1.0.0':{issuedAt:new Date(Date.now()-1000).toISOString(),validUntil:new Date(Date.now()+3600000).toISOString(),vulnerabilities:[]}}};fs.writeFileSync(path.join(evidence,'quiet-local-fixture-feed.json'),JSON.stringify(feed,null,2)+'\n');
  const {guardExtension}=require(path.join(source,'src/quarantine.js')),{scanInVm}=require(path.join(source,'src/vm-scan.js'));
  const archivePath=path.join(fixtures,'benign.tgz'),bytes=fs.readFileSync(archivePath),integrity='sha512-'+crypto.createHash('sha512').update(bytes).digest('base64');
  quiet=await scanInVm('npm:resolver-benign@1.0.0',{allowExecution:true,guard:async(reference,opts)=>guardExtension(reference,{...opts,artifact:{archivePath,resolved:'https://registry.npmjs.org/resolver-benign/-/resolver-benign-1.0.0.tgz',integrity},config,quarantineRoot:path.join(fixtures,'quiet-quarantine'),vulnerabilityCheck:true,vulnerabilityProvider:async()=>feed.packages['resolver-benign@1.0.0'].vulnerabilities,sourceScan:true,scanDependencies:false,provenance:false,githubMetadata:false,githubDiff:false}),runVm:async opts=>{assert.equal(opts.artifactSha256,benign.artifactSha256);assert.equal(opts.scannerBuildId,expected.sourceBuildId);assert.equal(opts.policySha256,artifact.fingerprint(config));return benign.behavioral;}});
  assert.equal(quiet.verdict,'review');assert.equal(quiet.installationApproved,false);fs.writeFileSync(path.join(evidence,'quiet-mapping.json'),JSON.stringify(quiet,null,2)+'\n');
 }catch(e){error=e.stack||e.message;}
 const result={...metadata,completedAt:new Date().toISOString(),sourceStable:artifact.computeBuildId(source)===expected.sourceBuildId,passed:!error,error:error||null,quietCanaryNeverApproves:quiet?.verdict==='review'&&quiet?.installationApproved===false,total:25,attempted:runs.length,boundaryAttempted:runs.filter(r=>r.boundaryEligible).length,skipped:25-runs.length,runs};
 fs.writeFileSync(path.join(evidence,'results.json'),JSON.stringify(result,null,2)+'\n');console.log(JSON.stringify({report:path.join(evidence,'results.json'),passed:result.passed,attempted:result.attempted,total:25,skipped:result.skipped,error:result.error}));process.exitCode=result.passed?0:1;
})().catch(e=>{console.error(e);process.exitCode=1;});
