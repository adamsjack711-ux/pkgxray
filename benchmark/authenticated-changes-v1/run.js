#!/usr/bin/env node
"use strict";
const fs=require('node:fs'),os=require('node:os'),path=require('node:path'),crypto=require('node:crypto'),{spawnSync}=require('node:child_process');
const contract=require('./contract.json'),{fixture,write,hash,treeDigest,MARKER}=require('./fixtures');
function invoke(root,args,networkFile,execArgv=[]){
 const program=`const fs=require('node:fs');const deny=()=>{fs.appendFileSync(${JSON.stringify(networkFile)},'attempt\\n');throw Error('fixture network denied')};for(const n of ['node:http','node:https']){const m=require(n);m.request=deny;m.get=deny;}for(const n of ['connect','createConnection'])require('node:net')[n]=deny;for(const n of ['connect','createSocket'])require('node:dgram')[n]=deny;global.fetch=deny;process.argv=[process.execPath,${JSON.stringify(path.join(root,'bin/audit.js'))},...${JSON.stringify(args)}];Promise.resolve(require(${JSON.stringify(path.join(root,'bin/audit.js'))}).main()).catch(()=>{process.exitCode=3;});`;
 const env={PATH:process.env.PATH,HOME:os.tmpdir(),TMPDIR:os.tmpdir(),PKGXRAY_JEV_ENABLED:'0',NO_COLOR:'1'};
 const started=performance.now(),r=spawnSync(process.execPath,[...execArgv,'-e',program],{cwd:path.dirname(networkFile),env,encoding:'utf8',timeout:20000,maxBuffer:4*1024*1024});
 let data;try{data=JSON.parse(r.stdout);}catch{}
 return {exit:r.status,reason:data?.reason??null,data,stdout:r.stdout||'',stderr:r.stderr||'',durationMs:performance.now()-started,error:r.error?.message??null};
}
function produce(root,f,networkFile,overrides={}){const o={...f,...overrides};return invoke(root,['changes','snapshot','--format','json',...Object.entries({project:o.project,archives:o.archives,evidence:o.evidence,'scan-policy':o.scanPolicy,policy:o.policy,key:o.key,signer:o.signer||'local',output:o.output}).flatMap(([k,v])=>['--'+k,v])],networkFile);}
function resign(envelope,key,signerId=envelope.signerId){envelope.signerId=signerId;const {signature,...payload}=envelope;const canonical=value=>Array.isArray(value)?value.map(canonical):value&&typeof value==='object'?Object.fromEntries(Object.keys(value).sort().map(k=>[k,canonical(value[k])])):value;envelope.signature=crypto.sign(null,Buffer.from(JSON.stringify(canonical(payload))),key).toString('base64');return envelope;}
function run(root=path.resolve(__dirname,'../..')){
 root=path.resolve(root);const available=fs.existsSync(path.join(root,'src/change-snapshot.js'))&&fs.existsSync(path.join(root,'src/change-snapshot-prepare.js'));
 const startSourceCommit=spawnSync('git',['-C',root,'rev-parse','HEAD'],{encoding:'utf8'}).stdout?.trim()||null;
 const startRuntimeBuildId=require(path.join(root,'src/artifact.js')).BUILD_ID;
 const directory=fs.mkdtempSync(path.join(os.tmpdir(),'pkgxray-authenticated-acceptance-')),rows=[];
 try{for(const item of contract.cases){
  const dir=path.join(directory,item.id),f=fixture(dir,root,item.fixture==='transitive'?'transitive':item.fixture==='redaction'?'redaction':'direct');
  const networkFile=path.join(dir,'network-attempts'),beforeProjectHash=treeDigest(f.project);let result,setupPassed=true,findingProjectionPass=true;
  if(item.stage==='produce'){
   if(item.fixture==='missing-evidence')fs.rmSync(f.evidence);
   if(item.fixture==='stale-evidence'){const e=JSON.parse(fs.readFileSync(f.evidence));e.validUntil=new Date(Date.now()-1000).toISOString();write(f.evidence,e);}
   if(item.fixture==='missing-archive')fs.rmSync(Object.values(f.index)[0]);
   if(item.fixture==='digest-mismatch')fs.appendFileSync(Object.values(f.index)[0],'altered bytes');
   if(item.fixture==='unsupported-source'){f.lock.packages['node_modules/alpha'].resolved='file:../alpha';write(path.join(f.project,'package-lock.json'),f.lock);}
   if(item.fixture==='incomplete-cve-scan'){const e=JSON.parse(fs.readFileSync(f.evidence));e.packages['alpha@1.0.0'].vulnerabilities=[{id:'CVE-2099-0001',summary:'Inert fixture advisory',severity:[{type:'CVSS_V3',score:'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'}],database_specific:{severity:'HIGH'}}];write(f.evidence,e);}
   if(item.fixture==='bad-key')fs.writeFileSync(f.key,'not a private key');
   const hashBefore=treeDigest(f.project);result=produce(root,f,networkFile);f.inputHash=hashBefore;
  }else{
   const prepared=produce(root,f,networkFile);setupPassed=!available||prepared.exit===0&&prepared.reason==='UPDATE_SNAPSHOT_CREATED';
   const before=f.output,after=path.join(dir,'after-snapshot.json');if(fs.existsSync(before))fs.copyFileSync(before,after);
   let afterProject=f.project;
   if(available&&setupPassed){
    let envelope=JSON.parse(fs.readFileSync(before));const t=JSON.parse(fs.readFileSync(f.trust));
    if(item.fixture==='introduced-finding'){
     fs.rmSync(after,{force:true});
     const a=fixture(path.join(dir,'after-fixture'),root,'introduced-finding');afterProject=a.project;
     const p=produce(root,a,networkFile,{key:f.key,scanPolicy:f.scanPolicy,policy:f.policy,output:after});setupPassed=p.exit===0&&p.reason==='UPDATE_SNAPSHOT_CREATED';
     if(setupPassed){const ep=JSON.parse(fs.readFileSync(after));const findings=Object.values(ep.body.snapshot.evidence).flatMap(e=>e.outcome.report.findings);findingProjectionPass=findings.some(x=>x.category==='credential-access'&&x.line>=1)&&findings.every(x=>Object.keys(x).sort().join(',')==='category,fileSha256,identitySha256,line,severity'&&/^[a-f0-9]{64}$/.test(x.fileSha256)&&/^[a-f0-9]{64}$/.test(x.identitySha256));}
    }
    if(item.fixture==='rotated-key')write(after,resign(envelope,f.rotated.privateKey,'rotated'));
    if(item.fixture==='missing-envelope')fs.rmSync(before);
    if(item.fixture==='tampered-body'){envelope.body.validUntil=new Date(Date.now()+120000).toISOString();write(before,envelope);}
    if(item.fixture==='bad-signature'){envelope.signature=Buffer.alloc(64).toString('base64');write(before,envelope);}
    if(item.fixture==='unknown-signer'){delete t.signers.local;write(f.trust,t);}
    if(item.fixture==='revoked-signer'){t.signers.local.status='revoked';write(f.trust,t);}
    if(item.fixture==='wrong-purpose'){t.signers.local.purposes=['npm-install'];write(f.trust,t);}
    if(item.fixture==='revoked-snapshot'){const api=require(path.join(root,'src/change-snapshot.js'));t.revokedSnapshots=[api.snapshotIdentity(envelope)];write(f.trust,t);}
    if(item.fixture==='expired-snapshot'){envelope.body.validUntil=new Date(Date.now()-1000).toISOString();write(before,resign(envelope,f.keys.privateKey));}
    if(item.fixture==='stale-trust'){t.validUntil=new Date(Date.now()-1000).toISOString();write(f.trust,t);}
    if(item.fixture==='missing-trust')fs.rmSync(f.trust);
    if(item.fixture==='build-mismatch'){envelope.body.scannerBuildId='unsupported-fixture-build';write(before,resign(envelope,f.keys.privateKey));}
    if(item.fixture==='scan-policy-change'){const p=JSON.parse(fs.readFileSync(f.scanPolicy));p.maxAgeSeconds=3599;write(f.scanPolicy,p);}
    if(item.fixture==='review-policy-change'){const p=JSON.parse(fs.readFileSync(f.policy));p.rules['network-access']='warn';write(f.policy,p);}
    if(item.fixture==='before-input-change')fs.appendFileSync(path.join(f.project,'package.json'),'\n');
    if(item.fixture==='after-input-change'){afterProject=path.join(dir,'after-project');fs.cpSync(f.project,afterProject,{recursive:true});fs.appendFileSync(path.join(afterProject,'package-lock.json'),'\n');}
   }
   f.inputHash=treeDigest(f.project);f.afterProject=afterProject;f.afterHash=treeDigest(afterProject);
   result=invoke(root,['changes','--before',before,'--after',after,'--before-project',f.project,'--after-project',afterProject,'--scan-policy',f.scanPolicy,'--trust',f.trust,'--policy',f.policy,'--format','json'],networkFile);
  }
  const projectUnchanged=treeDigest(f.project)===(f.inputHash||beforeProjectHash)&&(!f.afterProject||treeDigest(f.afterProject)===f.afterHash);
  const lifecycleAbsent=!fs.existsSync(path.join(dir,'LIFECYCLE_RAN'))&&!fs.existsSync(path.join(dir,'after-fixture','LIFECYCLE_RAN'));
  const networkAbsent=!fs.existsSync(networkFile),outputWritten=fs.existsSync(f.output);
  const outputPass=item.stage!=='produce'||outputWritten===item.expected.outputWritten;
  const envelopeText=outputWritten?fs.readFileSync(f.output,'utf8'):'';
  const privacyPass=![result.stdout,result.stderr,envelopeText].some(s=>s.includes(MARKER)||s.includes('node lifecycle-marker.js')||s.includes('module.exports = 42;'));
  let projectionPass=true;if(available&&item.fixture==='redaction'&&outputWritten){const envelope=JSON.parse(envelopeText);const e=envelope.body.snapshot.evidence['node_modules/alpha'];projectionPass=e.metadataCoverage.ownership==='unavailable'&&e.metadataCoverage.provenance==='unavailable'&&e.manifest.provenance.status==='unavailable'&&e.manifest.maintainers.length===0&&Object.values(e.manifest.scripts).every(v=>/^sha256:[a-f0-9]{64}$/.test(v));}
  let exactArtifactsPass=true;if(available&&item.stage==='produce'&&result.reason==='UPDATE_SNAPSHOT_CREATED'){const body=JSON.parse(envelopeText).body;exactArtifactsPass=JSON.stringify(body.artifacts.map(x=>x.location).sort())===JSON.stringify(Object.keys(f.index).sort())&&body.artifacts.every(x=>x.archiveSha256===hash(fs.readFileSync(f.index[x.location]))&&x.integrity===f.lock.packages[x.location].integrity)&&Object.values(body.snapshot.evidence).every(e=>e.outcome.assessment.checks.source==='completed'&&e.outcome.assessment.checks.vulnerabilities==='completed');}
  const advisoryPass=result.data?.installationApproved===false&&result.data?.advisoryOnly===true&&(item.expected.exit===3?result.data?.status==='unavailable'&&result.data?.verdict==='review':true);
  const passed=available&&setupPassed&&result.exit===item.expected.exit&&result.reason===item.expected.reason&&projectUnchanged&&lifecycleAbsent&&networkAbsent&&outputPass&&privacyPass&&projectionPass&&exactArtifactsPass&&findingProjectionPass&&advisoryPass;
  rows.push({id:item.id,stage:item.stage,fixture:item.fixture,expected:item.expected,actual:{exit:result.exit,reason:result.reason,outputWritten,installationApproved:result.data?.installationApproved??null,advisoryOnly:result.data?.advisoryOnly??null,status:result.data?.status??null},supported:available,unsupported:!available,skipped:false,setupPassed,projectUnchanged,lifecycleAbsent,networkAbsent,outputPass,privacyPass,projectionPass,exactArtifactsPass,findingProjectionPass,advisoryPass,passed,durationMs:result.durationMs,stderr:result.stderr.slice(0,300),error:result.error});
 }}finally{fs.rmSync(directory,{recursive:true,force:true});}
 const sourceCommit=spawnSync('git',['-C',root,'rev-parse','HEAD'],{encoding:'utf8'}).stdout?.trim()||null;return {schemaVersion:1,contractId:contract.contractId,sourceCommit:startSourceCommit,endSourceCommit:sourceCommit,runtimeBuildId:startRuntimeBuildId,runtimeStable:require(path.join(root,'src/artifact.js')).computeBuildId(root)===startRuntimeBuildId,contractSha256:hash(fs.readFileSync(path.join(__dirname,'contract.json'))),evaluatedAt:new Date().toISOString(),root,total:rows.length,passed:rows.filter(r=>r.passed).length,unsupported:rows.filter(r=>r.unsupported).length,skipped:0,rows};
}
if(require.main===module){try{const report=run(process.argv[2]);process.stdout.write(JSON.stringify(report,null,2)+'\n');process.exitCode=report.passed===report.total?0:1;}catch(error){process.stderr.write(error.stack+'\n');process.exitCode=1;}}
module.exports={run,invoke,resign,produce};
