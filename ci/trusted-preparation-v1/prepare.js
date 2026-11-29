"use strict";
// Operator-only preparation of already acquired artifacts. No network, install,
// submitted code execution, or generic signing of imported observation claims.
const fs=require("node:fs/promises"),sync=require("node:fs"),path=require("node:path"),crypto=require("node:crypto");
const identity=require("./identity"),ROOT=path.resolve(__dirname,"../..");
const hash=b=>crypto.createHash("sha256").update(b).digest("hex");
const REASONS=new Set(["PREP_PLAN_INVALID","PREP_INPUT_INVALID","PREP_ARTIFACT_INVALID","PREP_EVIDENCE_INVALID","PREP_SCAN_INCOMPLETE","PREP_TRUST_INVALID","PREP_PUBLIC_INVALID","PREP_OUTPUT_INVALID","PREP_IDENTITY_INVALID","PREP_CONTEXT_INVALID"]);
function fail(reason){const e=new Error(reason);e.reason=reason;throw e;}
function exact(v,keys,reason){if(!v||typeof v!=="object"||Array.isArray(v)||JSON.stringify(Object.keys(v).sort())!==JSON.stringify([...keys].sort()))fail(reason);}
function checkedPlan(p){
 exact(p,["schemaVersion","repositoryId","baseCommit","headCommit","signerId","scannerBuildId","controllerBuildId","preparerBuildId"],"PREP_PLAN_INVALID");
 if(p.schemaVersion!==1||typeof p.repositoryId!=="string"||p.repositoryId.length>201||/[^\x21-\x7e]/.test(p.repositoryId)||!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(p.repositoryId)||typeof p.signerId!=="string"||p.signerId.length<1||p.signerId.length>80||/[^A-Za-z0-9_.-]/.test(p.signerId))fail("PREP_PLAN_INVALID");
 for(const key of ["baseCommit","headCommit","scannerBuildId","controllerBuildId","preparerBuildId"]){if(typeof p[key]!=="string"||p[key].length!==(key.endsWith("Commit")?40:64)||/[^a-f0-9]/.test(p[key]))fail("PREP_PLAN_INVALID");}return p;
}
async function regular(file,max=8*1024*1024){
 const initial=await fs.lstat(file);if(!initial.isFile()||initial.isSymbolicLink()||initial.nlink!==1||initial.size>max)throw Error("Invalid regular data");
 const fd=await fs.open(file,sync.constants.O_RDONLY|sync.constants.O_NOFOLLOW|sync.constants.O_NONBLOCK);
 try{const s=await fd.stat();if(!s.isFile()||s.nlink!==1||s.ino!==initial.ino||s.dev!==initial.dev||s.size>max)throw Error("Changed data");const chunks=[];let total=0;while(true){const b=Buffer.alloc(65536),r=await fd.read(b,0,b.length,null);if(!r.bytesRead)break;total+=r.bytesRead;if(total>max)throw Error("Data budget exceeded");chunks.push(b.subarray(0,r.bytesRead));}return Buffer.concat(chunks);}finally{await fd.close();}
}
async function directory(file){const s=await fs.lstat(file);if(!s.isDirectory()||s.isSymbolicLink())throw Error("Invalid directory");return s;}
async function assertAbsent(file){try{await fs.lstat(file);fail("PREP_OUTPUT_INVALID");}catch(e){if(e.code!=="ENOENT")throw e;}}
// Internal stability commitment only. No private paths, key/feed hashes or raw
// data from this inventory are exported to a public receipt.
async function inventory(root){
 const rows=[];let entries=0,total=0;
 async function walk(dir,relative,depth){if(depth>32)throw Error("Input depth budget");for(const entry of await fs.readdir(dir,{withFileTypes:true})){if(++entries>100000)throw Error("Input entry budget");const name=relative?relative+"/"+entry.name:entry.name,file=path.join(dir,entry.name),s=await fs.lstat(file);if(s.isSymbolicLink())throw Error("Aliased input");if(s.isDirectory()){rows.push([name,"directory",s.mode]);await walk(file,name,depth+1);}else{if(!s.isFile()||s.nlink!==1||s.size>64*1024*1024||(total+=s.size)>512*1024*1024)throw Error("Input file budget");rows.push([name,s.mode,hash(await regular(file,64*1024*1024))]);}}}
 await walk(root,"",0);rows.sort((a,b)=>a[0].localeCompare(b[0]));return hash(identity.canonical(rows));
}
async function artifactIndex(root,name,destination,core){
 try{
  const index=core.parseJson(await regular(path.join(root,"artifacts",name+".json")));if(!index||typeof index!=="object"||Array.isArray(index))throw Error();
  const result={};
  for(const [location,value]of Object.entries(index)){
   if(typeof value!=="string"||!value||value.includes("\\")||path.isAbsolute(value)||value.split("/").some(p=>!p||p==="."||p===".."))throw Error();
   let file=path.join(root,"artifacts");const parts=value.split("/");for(let i=0;i<parts.length;i++){file=path.join(file,parts[i]);const s=await fs.lstat(file);if(s.isSymbolicLink()||(i===parts.length-1?!s.isFile()||s.nlink!==1:!s.isDirectory()))throw Error();}
   result[location]=file;
  }
  await fs.writeFile(destination,JSON.stringify(result),{flag:"wx",mode:0o600});return destination;
 }catch{fail("PREP_ARTIFACT_INVALID");}
}
async function prepareKit(options){
 let parent,lock,lockPath,lockStat,stage,work,created=false;
 try{
  exact(options,["inputRoot","output"],"PREP_PLAN_INVALID");
  if(typeof options.inputRoot!=="string"||!options.inputRoot||typeof options.output!=="string"||!options.output)fail("PREP_PLAN_INVALID");
  if(process.getuid?.()===0||process.env.NODE_OPTIONS||process.env.NODE_PATH||process.execArgv.some(a=>/^(?:--require(?:=|$)|-r(?:.|$)|--import(?:=|$)|--(?:experimental-)?loader(?:=|$))/.test(a)))fail("PREP_CONTEXT_INVALID");
  const input=await directory(options.inputRoot).then(()=>fs.realpath(options.inputRoot)).catch(()=>fail("PREP_INPUT_INVALID"));
  parent=await directory(path.dirname(path.resolve(options.output))).then(()=>fs.realpath(path.dirname(path.resolve(options.output)))).catch(()=>fail("PREP_OUTPUT_INVALID"));
  const ps=await fs.lstat(parent);if(ps.uid!==process.getuid()||(ps.mode&0o777)!==0o700)fail("PREP_OUTPUT_INVALID");
  const output=path.join(parent,path.basename(path.resolve(options.output)));
  if(output===input||input.startsWith(output+path.sep)||output.startsWith(input+path.sep))fail("PREP_OUTPUT_INVALID");
  await assertAbsent(output);
  lockPath=path.join(parent,".pkgxray-preparation.lock");try{lock=await fs.open(lockPath,"wx",0o600);lockStat=await lock.stat();}catch{fail("PREP_OUTPUT_INVALID");}
  const planFile=path.join(input,"operator/plan.json");let planBytes,plan;
  try{planBytes=await regular(planFile);plan=checkedPlan(JSON.parse(new TextDecoder("utf8",{fatal:true}).decode(planBytes)));}catch(e){if(e.reason)throw e;fail("PREP_PLAN_INVALID");}
  try{if(identity.scannerBuildId(ROOT)!==plan.scannerBuildId||identity.controllerBuildId(ROOT)!==plan.controllerBuildId||identity.preparerBuildId(ROOT)!==plan.preparerBuildId)fail("PREP_IDENTITY_INVALID");}catch{fail("PREP_IDENTITY_INVALID");}
  const core=require("../../src/change-snapshot"),{loadPublicDocuments}=require("./public-documents"),{readProjectAtCommit}=require("../protected-pr-v1/pr-inputs");
  try{plan=checkedPlan(core.parseJson(planBytes));}catch{fail("PREP_PLAN_INVALID");}
  const paths={scanPolicy:path.join(input,"operator/scan-policy.json"),policy:path.join(input,"operator/review-policy.json"),trust:path.join(input,"operator/trust.json")};
  const docs=await loadPublicDocuments(paths);
  const signer=Object.hasOwn(docs.documents.trust.signers,plan.signerId)?docs.documents.trust.signers[plan.signerId]:null;
  try{if(!signer||signer.status!=="active")throw Error();core.fresh(signer,"PREP_TRUST_INVALID");}catch{fail("PREP_TRUST_INVALID");}
  const keyPath=path.join(input,"private/signing.key");let publicKey;
  try{const keyStat=await fs.lstat(keyPath);if(keyStat.uid!==process.getuid()||(keyStat.mode&0o177)!==0)throw Error();const key=crypto.createPrivateKey(await regular(keyPath,16384));if(key.asymmetricKeyType!=="ed25519")throw Error();publicKey=crypto.createPublicKey(key);if(publicKey.export({type:"spki",format:"pem"})!==signer.publicKey)throw Error();}catch{fail("PREP_TRUST_INVALID");}
  let initial;try{initial=await inventory(input);}catch{fail("PREP_INPUT_INVALID");}
  let before,after;try{before=await readProjectAtCommit({repository:path.join(input,"repository"),commit:plan.baseCommit});after=await readProjectAtCommit({repository:path.join(input,"repository"),commit:plan.headCommit});}catch{fail("PREP_INPUT_INVALID");}
  stage=await fs.mkdtemp(path.join(parent,".pkgxray-preparation-"));work=path.join(stage,"private-work");await fs.mkdir(work,{mode:0o700});
  const kit=path.join(stage,"kit");await fs.mkdir(kit,{mode:0o700});for(const name of ["operator","inputs"])await fs.mkdir(path.join(kit,name),{mode:0o755});
  const publicFiles={"operator/trust.json":docs.bytes.trust,"operator/scan-policy.json":docs.bytes.scanPolicy,"operator/review-policy.json":docs.bytes.policy};
  publicFiles["operator/selection.json"]=Buffer.from(JSON.stringify({schemaVersion:1,repositoryId:plan.repositoryId,baseCommit:plan.baseCommit,headCommit:plan.headCommit,scannerBuildId:plan.scannerBuildId,controllerBuildId:plan.controllerBuildId},null,2)+"\n");
  for(const [relative,bytes]of Object.entries(publicFiles))await fs.writeFile(path.join(kit,relative),bytes,{flag:"wx",mode:0o644});
  const evidence=path.join(input,"evidence/evidence.json");const snapshots={};
  for(const [side,projectInput]of [["before",before],["after",after]]){
   const project=path.join(work,side);await fs.mkdir(project,{mode:0o700});for(const [name,bytes]of [["package.json",projectInput.manifestBytes],["package-lock.json",projectInput.lockBytes]])await fs.writeFile(path.join(project,name),bytes,{flag:"wx",mode:0o600});
   const archives=await artifactIndex(input,side,path.join(work,side+"-archives.json"),core),sealed=path.join(work,side+"-snapshot.json");
   try{await require("../../src/change-snapshot-prepare").prepareSnapshot({project,archives,evidence,scanPolicy:paths.scanPolicy,policy:paths.policy,key:keyPath,signer:plan.signerId,output:sealed});}
   catch(e){const mapping={UPDATE_SNAPSHOT_ARCHIVE_INVALID:"PREP_ARTIFACT_INVALID",UPDATE_SNAPSHOT_EVIDENCE_INVALID:"PREP_EVIDENCE_INVALID",UPDATE_SNAPSHOT_SCAN_INCOMPLETE:"PREP_SCAN_INCOMPLETE",UPDATE_SNAPSHOT_POLICY_INVALID:"PREP_PUBLIC_INVALID",UPDATE_SNAPSHOT_SIGNING_INVALID:"PREP_TRUST_INVALID"};fail(mapping[e.reason]||"PREP_INPUT_INVALID");}
   try{snapshots[side]=(await core.verifySnapshot({snapshot:sealed,project,trust:path.join(kit,"operator/trust.json"),scanPolicy:path.join(kit,"operator/scan-policy.json"),policy:path.join(kit,"operator/review-policy.json")})).snapshotSha256;}catch{fail("PREP_TRUST_INVALID");}
   publicFiles[`inputs/${side}.json`]=await regular(sealed);await fs.writeFile(path.join(kit,"inputs",side+".json"),publicFiles[`inputs/${side}.json`],{flag:"wx",mode:0o644});
  }
  // Validate the exact exported files against the selected project inputs again.
  const copied=await loadPublicDocuments({trust:path.join(kit,"operator/trust.json"),scanPolicy:path.join(kit,"operator/scan-policy.json"),policy:path.join(kit,"operator/review-policy.json")});
  for(const [side]of [["before"],["after"]]){try{await core.verifySnapshot({snapshot:path.join(kit,"inputs",side+".json"),project:path.join(work,side),trust:path.join(kit,"operator/trust.json"),scanPolicy:path.join(kit,"operator/scan-policy.json"),policy:path.join(kit,"operator/review-policy.json")});}catch{fail("PREP_TRUST_INVALID");}}
  for(const name of ["trust","scanPolicy","policy"])if(!docs.bytes[name].equals(copied.bytes[name]))fail("PREP_PUBLIC_INVALID");
  try{if((await inventory(input))!==initial||!(await regular(planFile)).equals(planBytes))fail("PREP_INPUT_INVALID");}catch{fail("PREP_INPUT_INVALID");}
  // Reads made before the initial inventory must still match the original
  // protected files, not merely their staged copies. Normal operator rotation
  // during preparation cannot export an earlier active trust record.
  try{for(const name of ["trust","scanPolicy","policy"])if(!(await regular(paths[name])).equals(docs.bytes[name]))fail("PREP_INPUT_INVALID");}catch{fail("PREP_INPUT_INVALID");}
  if(identity.scannerBuildId(ROOT)!==plan.scannerBuildId||identity.controllerBuildId(ROOT)!==plan.controllerBuildId||identity.preparerBuildId(ROOT)!==plan.preparerBuildId)fail("PREP_IDENTITY_INVALID");
  const envelopes=["before","after"].map(side=>core.parseJson(publicFiles[`inputs/${side}.json`]));
  const receipt={schemaVersion:1,reason:"PREP_KIT_CREATED",status:"prepared",advisoryOnly:true,evidenceOnly:true,installationApproved:false,selection:{repositoryId:plan.repositoryId,baseCommit:plan.baseCommit,headCommit:plan.headCommit},scannerBuildId:plan.scannerBuildId,controllerBuildId:plan.controllerBuildId,preparerBuildId:plan.preparerBuildId,signerId:plan.signerId,signerPublicKeySha256:hash(publicKey.export({type:"spki",format:"der"})),inputDigests:{beforeManifest:hash(before.manifestBytes),beforeLock:hash(before.lockBytes),afterManifest:hash(after.manifestBytes),afterLock:hash(after.lockBytes)},snapshots,exportedFiles:Object.fromEntries(Object.entries(publicFiles).map(([name,bytes])=>[name,hash(bytes)])),issuedAt:new Date().toISOString(),validUntil:new Date(Math.min(...envelopes.map(e=>Date.parse(e.body.validUntil)),Date.parse(docs.documents.trust.validUntil),Date.parse(signer.validUntil))).toISOString()};
  receipt.receiptSha256=identity.preparationReceiptIdentity(receipt);await fs.writeFile(path.join(kit,"preparation-receipt.json"),JSON.stringify(receipt,null,2)+"\n",{flag:"wx",mode:0o644});
  // Remove reconstructed raw project inputs before publication. The parent is
  // operator-owned0700 with an exclusive producer lock; untrusted same-UID/root
  // concurrent writers are outside this trusted-host publication model.
  await fs.rm(work,{recursive:true,force:true});work=null;
  await assertAbsent(output);
  // Long scans, inventories and cleanup must not publish an already expired kit.
  core.fresh(receipt,"PREP_TRUST_INVALID");
  await fs.rename(kit,output);created=true;return receipt;
 }catch(e){if(REASONS.has(e.reason))throw e;fail("PREP_INPUT_INVALID");}
 finally{
  if(stage){try{await fs.rm(stage,{recursive:true,force:true});}catch{/* No stage is selected by a verifier; committed output is complete. */}}
  if(lock){try{const current=await fs.lstat(lockPath);if(current.ino===lockStat.ino&&current.dev===lockStat.dev)await fs.unlink(lockPath);}catch{}await lock.close();}
  void created;
 }
}
async function main(args){let result;try{const values={};for(let i=0;i<args.length;i+=2){if(!["--input-root","--output"].includes(args[i])||Object.hasOwn(values,args[i])||!args[i+1]||args[i+1].startsWith("--"))fail("PREP_PLAN_INVALID");values[args[i]]=args[i+1];}result=await prepareKit({inputRoot:values["--input-root"],output:values["--output"]});}catch(e){result={schemaVersion:1,reason:REASONS.has(e.reason)?e.reason:"PREP_INPUT_INVALID",advisoryOnly:true,evidenceOnly:true,installationApproved:false};process.exitCode=3;}process.stdout.write(JSON.stringify(result)+"\n");}
if(require.main===module)main(process.argv.slice(2)).catch(()=>{process.stdout.write(JSON.stringify({schemaVersion:1,reason:"PREP_CONTEXT_INVALID",advisoryOnly:true,evidenceOnly:true,installationApproved:false})+"\n");process.exitCode=3;});
module.exports={prepareKit};
