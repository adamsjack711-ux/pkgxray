'use strict';
// Untimed controls for proposed fixed review grants. Never executes package code.
const fs=require('node:fs'),fsp=require('node:fs/promises'),path=require('node:path'),os=require('node:os'),crypto=require('node:crypto'),zlib=require('node:zlib');
const artifact=require('../../src/artifact'),{guardExtension}=require('../../src/quarantine'),{reviewIdentity}=require('../../src/review'),{receiptAuthorizes}=require('../../src/approval-policy');
async function main(){
 const dir=path.resolve(process.argv[2]),first=JSON.parse(fs.readFileSync(process.argv[3])),build=process.argv[4];
 if(!/^[a-f0-9]{64}$/.test(build||'')||artifact.computeBuildId(path.resolve(__dirname,'../..'))!==build||first.runtimeBuildId!==build)throw Error('Source mismatch');
 const inventory=JSON.parse(fs.readFileSync(dir+'/inventory.json')),config=first.config,tmp=await fsp.mkdtemp(path.join(os.tmpdir(),'pkgxray-perf-controls-')),rows=[];
 async function scan(p,{file=path.join(dir,p.archive),policy=config,vulnerabilities=[]}={}){
  const data=fs.readFileSync(file),integrity='sha512-'+crypto.createHash('sha512').update(data).digest('base64');
  return guardExtension(`npm:${p.name}@1.0.0`,{artifact:{archivePath:file,resolved:p.resolved,integrity},quarantineRoot:path.join(tmp,crypto.randomUUID()),config:policy,provenance:false,githubMetadata:false,githubDiff:false,sourceScan:true,vulnerabilityCheck:true,vulnerabilityProvider:async()=>vulnerabilities});
 }
 try{
  for(const p of [inventory.packages.find(p=>p.name.includes('leaf')),inventory.packages.find(p=>p.name.includes('parent'))]){
   const original=first.rows.find(r=>r.name===p.name),r=await scan(p),id=reviewIdentity(r.approval,{action:'install'});
   rows.push({id:'stable-'+p.name,passed:r.decision==='review'&&receiptAuthorizes(r.approval,{allowReview:true})&&id===original.reviewId,reviewId:id,priorReviewId:original.reviewId});
  }
  const p=inventory.packages[0],old=first.rows.find(r=>r.name===p.name).reviewId;
  const changed=path.join(tmp,'changed.tgz');fs.writeFileSync(changed,zlib.gzipSync(zlib.gunzipSync(fs.readFileSync(path.join(dir,p.archive))),{level:1}));
  const originalSha=p.archiveSha256,changedSha=crypto.createHash('sha256').update(fs.readFileSync(changed)).digest('hex'),r=await scan(p,{file:changed}),changedId=reviewIdentity(r.approval,{action:'install'});
  rows.push({id:'changed-archive-bytes',passed:changedSha!==originalSha&&Boolean(changedId)&&changedId!==old,priorArtifactSha256:originalSha,changedArtifactSha256:changedSha,priorReviewId:old,reviewId:changedId});
  const policy={...config,failOn:'block'},s=await scan(p,{policy}),policyId=reviewIdentity(s.approval,{action:'install'});
  rows.push({id:'changed-policy',passed:Boolean(policyId)&&policyId!==old,priorReviewId:old,reviewId:policyId});
  const v=await scan(p,{vulnerabilities:[{id:'CVE-2099-0001',summary:'Inert local fixture advisory',database_specific:{severity:'CRITICAL'}}]}),vId=reviewIdentity(v.approval,{action:'install'});
  rows.push({id:'changed-required-evidence',passed:!receiptAuthorizes(v.approval,{allowReview:true})&&vId!==old,decision:v.decision,checks:v.assessment?.checks,priorReviewId:old,reviewId:vId});
 }finally{await fsp.rm(tmp,{recursive:true,force:true});}
 console.log(JSON.stringify({schemaVersion:1,scope:'Untimed real-scanner review-identity controls only; no grant minted, human quality or timing claim; no-grant real prepare control remains pending',runtimeBuildId:build,passed:rows.filter(r=>r.passed).length,total:rows.length,skipped:0,rows},null,2));if(rows.some(r=>!r.passed))process.exitCode=1;
}main().catch(e=>{console.error(e.stack);process.exitCode=1;});
