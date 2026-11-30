'use strict';
// Untimed real-scanner fixture eligibility discovery, not a performance sample.
const fs=require('node:fs'),fsp=require('node:fs/promises'),path=require('node:path'),os=require('node:os'),crypto=require('node:crypto');
const root=path.resolve(__dirname,'../..'),artifact=require('../../src/artifact');
const {guardExtension}=require('../../src/quarantine'),{reviewIdentity}=require('../../src/review'),{receiptAuthorizes}=require('../../src/approval-policy');
async function main(){
 const directory=path.resolve(process.argv[2]),expected=process.argv[3];
 if(!/^[a-f0-9]{64}$/.test(expected||'')||artifact.computeBuildId(root)!==expected)throw Error('Explicit runtime source mismatch');
 const raw=fs.readFileSync(path.join(directory,'inventory.json')),inventory=JSON.parse(raw),config=require('../../src/config').loadConfig({cwd:path.join(directory,'project')}).config;
 const home=await fsp.mkdtemp(path.join(os.tmpdir(),'pkgxray-perf-eligibility-')),rows=[];
 try{for(const p of inventory.packages){
  const file=path.join(directory,p.archive),bytes=fs.readFileSync(file);
  if(crypto.createHash('sha256').update(bytes).digest('hex')!==p.archiveSha256)throw Error('Fixture archive changed');
  const r=await guardExtension(`npm:${p.name}@1.0.0`,{artifact:{archivePath:file,resolved:p.resolved,integrity:p.integrity},quarantineRoot:path.join(home,p.name),config,provenance:false,githubMetadata:false,githubDiff:false,sourceScan:true,vulnerabilityCheck:true,vulnerabilityProvider:async()=>[]});
  rows.push({name:p.name,artifactSha256:p.archiveSha256,decision:r.decision,verdict:r.report?.verdict,checks:r.assessment?.checks,findings:r.report?.findings?.map(f=>({category:f.category,severity:f.severity})),actualReceipt:r.approval,reviewId:r.approval?reviewIdentity(r.approval,{action:'install'}):null,receiptReviewEligible:receiptAuthorizes(r.approval,{allowReview:true}),skipped:false});
 }}finally{await fsp.rm(home,{recursive:true,force:true});}
 if(artifact.computeBuildId(root)!==expected)throw Error('Runtime changed');
 console.log(JSON.stringify({schemaVersion:1,scope:'Untimed fixture eligibility discovery only; not performance, independent labels or approval of real packages',runtimeBuildId:expected,node:process.version,platform:process.platform,arch:process.arch,uid:process.getuid?.(),networkInterfaces:Object.keys(os.networkInterfaces()),config,inventorySha256:crypto.createHash('sha256').update(raw).digest('hex'),total:rows.length,allow:rows.filter(r=>r.decision==='allow').length,review:rows.filter(r=>r.decision==='review').length,other:rows.filter(r=>!['allow','review'].includes(r.decision)).length,skipped:0,rows},null,2));
}
main().catch(e=>{console.error(e.stack);process.exitCode=1;});
