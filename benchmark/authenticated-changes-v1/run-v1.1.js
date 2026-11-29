#!/usr/bin/env node
"use strict";
const fs=require('node:fs'),os=require('node:os'),path=require('node:path'),{spawnSync}=require('node:child_process');
const {fixture,write,hash,treeDigest}=require('./fixtures'),{invoke,produce}=require('./run');
function run(root=path.resolve(__dirname,'../..')){
 root=path.resolve(root);const contracts=['contract-v1.1.json','contract-v1.2.json'].map(name=>require('./'+name));const available=fs.existsSync(path.join(root,'src/change-snapshot-prepare.js'));
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'pkgxray-auth-regressions-')),rows=[];
 try{for(const c of contracts)for(const item of c.cases){
  const f=fixture(path.join(dir,item.id),root,item.fixture==='private-license'?'private-license':'direct'),networkFile=path.join(f.directory,'network-attempts'),initial=treeDigest(f.project);
  let result,setupPassed=true,preloadMarkerExists=false,producerIdentity=null;
  if(item.stage==='produce')result=produce(root,f,networkFile);
  else{
   const prepared=produce(root,f,networkFile);setupPassed=!available||prepared.exit===0&&prepared.reason==='UPDATE_SNAPSHOT_CREATED';
   if(item.fixture==='revoke-producer-identity'){
    producerIdentity=prepared.data?.snapshotSha256??null;
    const t=JSON.parse(fs.readFileSync(f.trust));t.revokedSnapshots=[producerIdentity];write(f.trust,t);
   }
   const args=['changes','--before',f.output,'--after',f.output,'--before-project',f.project,'--after-project',f.project,'--scan-policy',f.scanPolicy,'--trust',f.trust,'--policy',f.policy,'--format','json'];
   const execArgv=[];
   if(item.fixture==='exec-argv-preload'){
    const preload=path.join(f.directory,'inert-preload.cjs'),marker=path.join(f.directory,'PRELOAD_RAN');fs.writeFileSync(preload,`require('node:fs').writeFileSync(${JSON.stringify(marker)},'inert preload executed before guard');`);execArgv.push('--require',preload);
    result=invoke(root,args,networkFile,execArgv);preloadMarkerExists=fs.existsSync(marker);
   }else result=invoke(root,args,networkFile);
  }
  const outputWritten=fs.existsSync(f.output),text=result.stdout+result.stderr+(outputWritten?fs.readFileSync(f.output,'utf8'):'');
  const projectUnchanged=treeDigest(f.project)===initial,networkAbsent=!fs.existsSync(networkFile),lifecycleAbsent=!fs.existsSync(path.join(f.directory,'LIFECYCLE_RAN')),privacyPass=!text.includes('PRIVATE-LICENSE-MARKER-73925');
  const advisoryPass=result.data?.installationApproved===false&&result.data?.advisoryOnly===true&&result.data?.status==='unavailable'&&result.data?.verdict==='review';
  const passed=advisoryPass&&available&&setupPassed&&result.exit===item.expected.exit&&result.reason===item.expected.reason&&projectUnchanged&&networkAbsent&&lifecycleAbsent&&privacyPass&&(item.stage!=='produce'||!outputWritten)&&(item.fixture!=='exec-argv-preload'||preloadMarkerExists)&&(item.fixture!=='revoke-producer-identity'||/^[a-f0-9]{64}$/.test(producerIdentity));
  rows.push({id:item.id,expected:item.expected,actual:{exit:result.exit,reason:result.reason,outputWritten,installationApproved:result.data?.installationApproved??null,advisoryOnly:result.data?.advisoryOnly??null,status:result.data?.status??null},producerIdentity,preloadMarkerExists,setupPassed,projectUnchanged,networkAbsent,lifecycleAbsent,privacyPass,advisoryPass,passed,supported:available,unsupported:!available,skipped:false,stderr:result.stderr.slice(0,300),durationMs:result.durationMs});
 }}finally{fs.rmSync(dir,{recursive:true,force:true});}
 return {schemaVersion:1,contractIds:contracts.map(c=>c.contractId),contractSha256s:contracts.map((c,i)=>hash(fs.readFileSync(path.join(__dirname,['contract-v1.1.json','contract-v1.2.json'][i])))),sourceCommit:spawnSync('git',['-C',root,'rev-parse','HEAD'],{encoding:'utf8'}).stdout?.trim()||null,runtimeBuildId:require(path.join(root,'src/artifact.js')).BUILD_ID,total:rows.length,passed:rows.filter(r=>r.passed).length,unsupported:rows.filter(r=>r.unsupported).length,skipped:0,rows};
}
if(require.main===module){try{const r=run(process.argv[2]);console.log(JSON.stringify(r,null,2));process.exitCode=r.total===r.passed?0:1;}catch(e){console.error(e.stack);process.exitCode=1;}}
module.exports={run};
