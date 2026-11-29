#!/usr/bin/env node
'use strict';
const fs=require('node:fs'),os=require('node:os'),path=require('node:path'),crypto=require('node:crypto'),{spawnSync}=require('node:child_process');
const contract=require('./contract.json'),{setup,hash,treeDigest}=require('./fixtures');
const ROOT=path.resolve(__dirname,'../..');
function controllerDigest(root){const h=crypto.createHash('sha256');for(const relative of['.github/action/protected-pr.js','ci/protected-pr-v1/entrypoint.sh','ci/protected-pr-v1/identity.js','ci/protected-pr-v1/job.js','ci/protected-pr-v1/pr-inputs.js']){const bytes=fs.readFileSync(path.join(root,relative));h.update(`${relative}\0${bytes.length}\0`);h.update(bytes);}return h.digest('hex');}
function run(root=ROOT,options={}){
 root=path.resolve(root);const job=path.join(root,'ci/protected-pr-v1/job.js'),available=fs.existsSync(job);const selected=options.caseId?contract.cases.filter(x=>x.id===options.caseId):contract.cases;if(!selected.length)throw Error('unknown case');
 const sourceCommit=spawnSync('git',['-C',root,'rev-parse','HEAD'],{encoding:'utf8'}).stdout?.trim()||null,build=require(path.join(root,'src/artifact.js')).BUILD_ID;
 const initialControllerBuildId=available?controllerDigest(root):null;
 const sharedTemporaryRoot=path.join(os.homedir(),'.cache/pkgxray-protected-pr');fs.mkdirSync(sharedTemporaryRoot,{recursive:true});
 const temporary=fs.mkdtempSync(path.join(sharedTemporaryRoot,'acceptance-')),rows=[];
 const image=options.image||process.env.PKGXRAY_PROTECTED_PR_IMAGE||'pkgxray-protected-pr:local';const imageInspection=spawnSync('docker',['image','inspect',image,'--format','{{json .}}'],{encoding:'utf8',timeout:10000});let imageData;try{imageData=JSON.parse(imageInspection.stdout);}catch{}
 try{for(const item of selected){
  if(!available){rows.push({id:item.id,expected:item.expected,actual:{exit:null,reason:null},supported:false,unsupported:true,skipped:false,passed:false,commandAttempted:false,failure:'Protected command is absent on selected baseline.'});continue;}
  if(!imageData){rows.push({id:item.id,expected:item.expected,actual:{exit:null,reason:null},supported:true,unsupported:false,skipped:false,passed:false,commandAttempted:false,failure:'Required prepared Docker image unavailable.'});continue;}
  const f=setup(path.join(temporary,item.id),root,item,initialControllerBuildId),trace=path.join(f.output,'trace.log');
  const mounts=[['scanner',root],['runner',path.join(root,'ci/protected-pr-v1')],['operator',f.operator],['repository',f.repository],['inputs',f.inputs]];
  const writable=item.fixture==='mutable-scanner'?'scanner':item.fixture==='mutable-operator'?'operator':item.fixture==='mutable-repository'?'repository':null;
  const args=['run','--rm','--network','none','--user','10001:10001','--cap-drop','ALL','--security-opt','no-new-privileges','--read-only','--pids-limit','128','--memory','512m','--tmpfs','/tmp:rw,noexec,nosuid,size=64m,uid=10001,gid=10001,mode=0700',...mounts.flatMap(([name,source])=>['--mount',`type=bind,source=${source},target=/${name}${name===writable?'':',readonly'}`]),'--mount',`type=bind,source=${f.output},target=/output`,'--entrypoint','/usr/bin/strace',image,'-f','-qq','-e','trace=network,execve','-o','/output/trace.log','node','/runner/job.js'];
  const started=performance.now(),result=spawnSync('docker',args,{encoding:'utf8',timeout:45000,maxBuffer:8*1024*1024}),durationMs=performance.now()-started;let decision,receipt;
  try{decision=JSON.parse(result.stdout);}catch{}
  const receiptFile=path.join(f.output,'result.json');try{receipt=JSON.parse(fs.readFileSync(receiptFile,'utf8'));}catch{}
  const log=fs.existsSync(trace)?fs.readFileSync(trace,'utf8'):'';
  const networkConnections=(log.match(/(?:socket|connect|sendto|sendmsg)\([^\n]*(?:AF_INET6?\b|sin6?_port=)/g)||[]).length;
  const inputUnchanged=Object.entries(f.mountedDigests).every(([name,digest])=>treeDigest(f[name])===digest);
  const lifecycleAbsent=!fs.existsSync(path.join(f.directory,'preparation/before/LIFECYCLE_RAN'))&&!fs.existsSync(path.join(f.directory,'preparation/after/LIFECYCLE_RAN'));
  const hooksAbsent=['GIT_CONFIG_RAN','GIT_ALIAS_RAN','GIT_HOOK_RAN'].every(n=>!fs.existsSync(path.join(f.output,n)));
  const receiptPass=Boolean(receipt)&&JSON.stringify(decision)===JSON.stringify(receipt)&&decision?.installationApproved===false;
  const reasonPass=decision?.reason===item.expected.reason&&(item.expected.reviewReason===null||decision?.reviewReason===item.expected.reviewReason);
  const verdictPass=item.expected.exit!==0||decision?.verdict==='safe';
  // Root receipt schema binding checks are refined against its fixed API before final execution.
  const knownSelection=decision?.selection;const selectionPass=item.expected.reason==='PR_REVIEW_CONTEXT_INVALID'||item.expected.reason==='PR_REVIEW_COMMIT_INVALID'?knownSelection===null||knownSelection?.repositoryId===f.selection.repositoryId&&knownSelection?.baseCommit===f.selection.baseCommit&&knownSelection?.headCommit===f.selection.headCommit:knownSelection?.repositoryId===f.selection.repositoryId&&knownSelection?.baseCommit===f.selection.baseCommit&&knownSelection?.headCommit===f.selection.headCommit;
  const expectedDigests={beforeManifest:f.expectedInputs.beforeManifestSha256,beforeLock:f.expectedInputs.beforeLockfileSha256,afterManifest:f.expectedInputs.afterManifestSha256,afterLock:f.expectedInputs.afterLockfileSha256};
  const completeBindings=item.expected.exit!==0||Object.entries(expectedDigests).every(([k,v])=>decision?.inputDigests?.[k]===v)&&decision?.snapshots?.before===f.beforeSnapshotId&&decision?.snapshots?.after===f.afterSnapshotId&&['before','after'].every(k=>decision?.envelopeFileDigests?.[k]===hash(fs.readFileSync(path.join(f.inputs,k+'.json'))));
  const payload=decision?Object.fromEntries(Object.entries(decision).filter(([key])=>key!=='decisionSha256')):null;const canonical=v=>Array.isArray(v)?v.map(canonical):v&&typeof v==='object'?Object.fromEntries(Object.keys(v).sort().map(k=>[k,canonical(v[k])])):v;
  const decisionDigestPass=decision?.decisionSha256===hash(JSON.stringify(canonical(payload)));
  const bindingPass=selectionPass&&decision?.scannerBuildId===build&&decision?.controllerBuildId===f.selection.controllerBuildId&&completeBindings&&decisionDigestPass;
  const privacyPass=![result.stdout,result.stderr,receipt?JSON.stringify(receipt):''].some(text=>text.includes('PRIVATE KEY')||text.includes('node lifecycle-marker.js')||text.includes('module.exports = 42;'));
  const passed=result.status===item.expected.exit&&reasonPass&&verdictPass&&receiptPass&&bindingPass&&inputUnchanged&&lifecycleAbsent&&hooksAbsent&&networkConnections===0&&fs.existsSync(trace)&&f.preparationNetworkAbsent&&privacyPass;
  const row={id:item.id,fixture:item.fixture,expected:item.expected,actual:{exit:result.status,reason:decision?.reason??null,reviewReason:decision?.reviewReason??null},supported:true,unsupported:false,skipped:false,commandAttempted:true,passed,reasonPass,verdictPass,receiptPass,bindingPass,inputUnchanged,lifecycleAbsent,hooksAbsent,privacyPass,networkConnections,tracePresent:fs.existsSync(trace),preparationNetworkAbsent:f.preparationNetworkAbsent,durationMs,selection:f.selection,expectedInputs:f.expectedInputs,expectedSnapshots:{before:f.beforeSnapshotId,after:f.afterSnapshotId},decision:decision??null,stderr:result.stderr?.slice(0,2000)||'',error:result.error?.message??null};rows.push(row);
  if(options.output){const destination=path.join(options.output,item.id);fs.mkdirSync(destination,{recursive:true});for(const name of['result.json','trace.log'])if(fs.existsSync(path.join(f.output,name)))fs.copyFileSync(path.join(f.output,name),path.join(destination,name));for(const name of['before.json','after.json'])fs.copyFileSync(path.join(f.inputs,name),path.join(destination,name));fs.writeFileSync(path.join(destination,'controller-stderr.log'),result.stderr||'');}
 }}finally{fs.rmSync(temporary,{recursive:true,force:true});}
 return {schemaVersion:1,contractId:contract.contractId,contractSha256:hash(fs.readFileSync(path.join(__dirname,'contract.json'))),sourceCommit,runtimeBuildId:build,controllerBuildId:initialControllerBuildId,controllerStable:!available||controllerDigest(root)===initialControllerBuildId,runtimeStable:require(path.join(root,'src/artifact.js')).computeBuildId(root)===build,image:{name:image,id:imageData?.Id??null,architecture:imageData?.Architecture??null,os:imageData?.Os??null},scope:'One local managed Linux Docker runner; no hosted Action or native OS compatibility claim.',total:rows.length,passed:rows.filter(r=>r.passed).length,unsupported:rows.filter(r=>r.unsupported).length,skipped:0,rows};
}
if(require.main===module){try{const args=process.argv.slice(2),root=args[0]&&!args[0].startsWith('--')?args.shift():ROOT,options={};for(let i=0;i<args.length;i+=2){if(args[i]==='--output')options.output=path.resolve(args[i+1]);else if(args[i]==='--case')options.caseId=args[i+1];else if(args[i]==='--image')options.image=args[i+1];else throw Error('unsupported harness option');}const report=run(root,options);console.log(JSON.stringify(report,null,2));process.exitCode=report.total===report.passed?0:1;}catch(error){console.error(error.stack);process.exitCode=1;}}
module.exports={run,controllerDigest};
