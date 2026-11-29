"use strict";
// Fixed protected verifier. All paths are operator mount points, never PR flags.
const fs=require("node:fs/promises"),sync=require("node:fs"),path=require("node:path"),os=require("node:os"),crypto=require("node:crypto");
const {controllerBuildId,scannerBuildId,decisionIdentity}=require("./identity");
const hash=b=>crypto.createHash("sha256").update(b).digest("hex");
const fail=reason=>{const e=new Error(reason);e.reason=reason;throw e;};
const reasonSet=new Set(["PR_REVIEW_CONTEXT_INVALID","PR_REVIEW_SELECTION_INVALID","PR_REVIEW_COMMIT_INVALID","PR_REVIEW_INPUT_INVALID","PR_REVIEW_EVIDENCE_INVALID","PR_REVIEW_OUTPUT_INVALID"]);
const isHex=v=>typeof v==="string"&&v.length===64&&/^[a-f0-9]+$/.test(v);
const roots=["/scanner","/runner","/operator","/repository","/inputs"];
function decoded(v){return v.replace(/\\([0-7]{3})/g,(_,oct)=>String.fromCharCode(parseInt(oct,8)));}
async function boundary(){
 if(process.platform!=="linux"||process.argv.length!==2||process.argv[1]!=="/runner/job.js"||process.execPath!=="/usr/local/bin/node"||process.execArgv.length||process.env.NODE_OPTIONS||process.env.NODE_PATH)fail("PR_REVIEW_CONTEXT_INVALID");
 const status=await fs.readFile("/proc/self/status","utf8");
 for(const field of ["Uid","Gid"]){const values=status.match(new RegExp(`^${field}:\\s*(.*)$`,"m"))?.[1].trim().split(/\s+/);if(!values||values.some(v=>Number(v)===0))fail("PR_REVIEW_CONTEXT_INVALID");}
 for(const field of ["CapEff","CapPrm","CapInh","CapBnd","CapAmb"])if(!/^0+$/.test(status.match(new RegExp(`^${field}:\\s*(\\S+)`,"m"))?.[1]||""))fail("PR_REVIEW_CONTEXT_INVALID");
 if(status.match(/^NoNewPrivs:\s*(\S+)/m)?.[1]!=="1"||Object.keys(os.networkInterfaces()).some(name=>name!=="lo"))fail("PR_REVIEW_CONTEXT_INVALID");
 const mounts=(await fs.readFile("/proc/self/mountinfo","utf8")).trim().split("\n").map(line=>{const p=line.split(" ");return{at:decoded(p[4]),readOnly:p[5].split(",").includes("ro"),type:p[p.indexOf("-")+1]};});
 for(const root of roots){
  const stat=await fs.lstat(root);if(!stat.isDirectory()||stat.isSymbolicLink()||await fs.realpath(root)!==root)fail("PR_REVIEW_CONTEXT_INVALID");
  if(!mounts.some(m=>m.at===root&&m.readOnly)||mounts.some(m=>m.at.startsWith(root+"/")&&!m.readOnly))fail("PR_REVIEW_CONTEXT_INVALID");
 }
 // No host sockets or unrelated bind mounts belong in the verifier.
 const virtual={"/tmp":"tmpfs","/proc":"proc","/proc/bus":"proc","/proc/fs":"proc","/proc/irq":"proc","/proc/sys":"proc","/proc/sysrq-trigger":"proc","/proc/acpi":"tmpfs","/proc/interrupts":"tmpfs","/proc/kcore":"tmpfs","/proc/keys":"tmpfs","/proc/latency_stats":"tmpfs","/proc/scsi":"tmpfs","/proc/timer_list":"tmpfs","/dev":"tmpfs","/dev/pts":"devpts","/dev/mqueue":"mqueue","/dev/shm":"tmpfs","/sys":"sysfs","/sys/fs/cgroup":"cgroup2","/sys/firmware":"tmpfs"};
 const allowed=new Set(["/","/output",...roots,"/etc/hosts","/etc/hostname","/etc/resolv.conf",...Object.keys(virtual)]);
 if(!mounts.some(m=>m.at==="/"&&m.readOnly)||mounts.some(m=>!allowed.has(m.at)||(Object.hasOwn(virtual,m.at)&&virtual[m.at]!==m.type)))fail("PR_REVIEW_CONTEXT_INVALID");
 const output=await fs.lstat("/output");if(!output.isDirectory()||output.isSymbolicLink()||await fs.realpath("/output")!=="/output")fail("PR_REVIEW_CONTEXT_INVALID");
 for(const [dir,names]of [["/operator",["selection.json","trust.json","scan-policy.json","review-policy.json","event.json"]],["/inputs",["before.json","after.json"]]]){
  if((await fs.readdir(dir)).some(name=>!names.includes(name)))fail("PR_REVIEW_CONTEXT_INVALID");
 }
 // The image-installed command must match this reviewed controller revision.
 if(!(await fs.readFile("/usr/local/libexec/pkgxray-protected-pr")).equals(await fs.readFile("/runner/entrypoint.sh")))fail("PR_REVIEW_CONTEXT_INVALID");
 for(const name of ["job.js","pr-inputs.js","identity.js","entrypoint.sh"]){if(!(await fs.readFile(`/runner/${name}`)).equals(await fs.readFile(`/scanner/ci/protected-pr-v1/${name}`)))fail("PR_REVIEW_CONTEXT_INVALID");}
}
async function readRegular(file,max=8*1024*1024){
 const stat=await fs.lstat(file);if(!stat.isFile()||stat.isSymbolicLink()||stat.nlink!==1||stat.size>max)throw Error("Invalid regular input");
 const fd=await fs.open(file,sync.constants.O_RDONLY|sync.constants.O_NOFOLLOW|sync.constants.O_NONBLOCK);
 try{const opened=await fd.stat();if(opened.ino!==stat.ino||opened.dev!==stat.dev||!opened.isFile()||opened.nlink!==1)throw Error("Changed input");let total=0;const chunks=[];while(true){const b=Buffer.alloc(65536),r=await fd.read(b,0,b.length,null);if(!r.bytesRead)break;total+=r.bytesRead;if(total>max)throw Error("Input budget exceeded");chunks.push(b.subarray(0,r.bytesRead));}return Buffer.concat(chunks);}finally{await fd.close();}
}
function selectionChecked(s){
 const wanted=["schemaVersion","repositoryId","baseCommit","headCommit","scannerBuildId","controllerBuildId"].sort();
 if(!s||typeof s!=="object"||Array.isArray(s)||JSON.stringify(Object.keys(s).sort())!==JSON.stringify(wanted)||s.schemaVersion!==1||typeof s.repositoryId!=="string"||s.repositoryId.length>201||/[^\x21-\x7e]/.test(s.repositoryId)||!(/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/).test(s.repositoryId)||typeof s.baseCommit!=="string"||typeof s.headCommit!=="string"||!isHex(s.scannerBuildId)||!isHex(s.controllerBuildId))fail("PR_REVIEW_SELECTION_INVALID");
 return s;
}
async function run(){
 let workspace,exit=3;
 const receipt={schemaVersion:1,reason:"PR_REVIEW_CONTEXT_INVALID",verdict:"review",status:"unavailable",advisoryOnly:true,installationApproved:false,selection:null,scannerBuildId:null,controllerBuildId:null,snapshots:{before:null,after:null},inputDigests:{beforeManifest:null,beforeLock:null,afterManifest:null,afterLock:null},envelopeFileDigests:{before:null,after:null},reviewReason:null};
 try{receipt.controllerBuildId=controllerBuildId("/scanner");receipt.scannerBuildId=scannerBuildId("/scanner");}catch{/* Unknown identities remain null on a refused context. */}
 try{
  await boundary();
  try{await fs.lstat("/output/result.json");fail("PR_REVIEW_OUTPUT_INVALID");}catch(e){if(e.code!=="ENOENT")throw e;}
  let selected;
  try{const raw=await readRegular("/operator/selection.json");selected=selectionChecked(JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(raw)));}catch(e){if(e.reason)throw e;fail("PR_REVIEW_SELECTION_INVALID");}
  if([selected.baseCommit,selected.headCommit].some(v=>v.length!==40||!/^[a-f0-9]+$/.test(v)))fail("PR_REVIEW_COMMIT_INVALID");
  receipt.selection={repositoryId:selected.repositoryId,baseCommit:selected.baseCommit,headCommit:selected.headCommit};
  receipt.controllerBuildId=controllerBuildId("/scanner");receipt.scannerBuildId=scannerBuildId("/scanner");
  if(receipt.controllerBuildId!==selected.controllerBuildId||receipt.scannerBuildId!==selected.scannerBuildId)fail("PR_REVIEW_CONTEXT_INVALID");
  // Only now is scanner code known to match independently authorized bytes.
  const core=require("/scanner/src/change-snapshot");
  // Enforce strict JSON duplicate-key semantics for protected selection too.
  selected=selectionChecked(core.parseJson(await readRegular("/operator/selection.json")));
  if(selected.controllerBuildId!==receipt.controllerBuildId||selected.scannerBuildId!==receipt.scannerBuildId||selected.baseCommit!==receipt.selection.baseCommit||selected.headCommit!==receipt.selection.headCommit||selected.repositoryId!==receipt.selection.repositoryId)fail("PR_REVIEW_SELECTION_INVALID");
  const {readProjectAtCommit}=require("./pr-inputs");
  const before=await readProjectAtCommit({repository:"/repository",commit:selected.baseCommit}),after=await readProjectAtCommit({repository:"/repository",commit:selected.headCommit});
  receipt.inputDigests={beforeManifest:hash(before.manifestBytes),beforeLock:hash(before.lockBytes),afterManifest:hash(after.manifestBytes),afterLock:hash(after.lockBytes)};
  workspace=await fs.mkdtemp("/tmp/pkgxray-protected-pr-");
  for(const [name,input]of [["before",before],["after",after]]){await fs.mkdir(path.join(workspace,name));await fs.writeFile(path.join(workspace,name,"package.json"),input.manifestBytes,{flag:"wx",mode:0o600});await fs.writeFile(path.join(workspace,name,"package-lock.json"),input.lockBytes,{flag:"wx",mode:0o600});}
  for(const name of ["before","after"]){try{receipt.envelopeFileDigests[name]=hash(await readRegular(`/inputs/${name}.json`));}catch{/* Missing envelope remains an explicit verifier error. */}}
  let compared;
  try{compared=await core.compareAuthenticatedChanges({before:"/inputs/before.json",after:"/inputs/after.json",beforeProject:path.join(workspace,"before"),afterProject:path.join(workspace,"after"),trust:"/operator/trust.json",scanPolicy:"/operator/scan-policy.json",policy:"/operator/review-policy.json"});}
  catch(e){receipt.reviewReason=typeof e.reason==="string"&&/^UPDATE_SNAPSHOT_[A-Z_]+$/.test(e.reason)?e.reason:null;fail("PR_REVIEW_EVIDENCE_INVALID");}
  if(compared.evidenceAuthenticated!==true||compared.installationApproved!==false||compared.advisoryOnly!==true)fail("PR_REVIEW_EVIDENCE_INVALID");
  receipt.snapshots=compared.snapshots;receipt.reviewReason=compared.reason;
  receipt.status=compared.status;receipt.verdict=compared.verdict;
  if(compared.status==="compared"&&compared.verdict==="safe"){receipt.reason="PR_REVIEW_SAFE";exit=0;}
  else if(compared.verdict==="block"){receipt.reason="PR_REVIEW_BLOCKED";exit=2;}
  else{receipt.reason="PR_REVIEW_REQUIRED";exit=3;}
 }catch(e){receipt.reason=reasonSet.has(e.reason)?e.reason:"PR_REVIEW_CONTEXT_INVALID";receipt.verdict="review";receipt.status="unavailable";exit=3;}
 finally{if(workspace){try{await fs.rm(workspace,{recursive:true,force:true});}catch{receipt.reason="PR_REVIEW_CONTEXT_INVALID";receipt.verdict="review";receipt.status="unavailable";exit=3;}}}
 receipt.decisionSha256=decisionIdentity(receipt);
 try{await fs.writeFile("/output/result.json",JSON.stringify(receipt,null,2)+"\n",{flag:"wx",mode:0o600});}
 catch{receipt.reason="PR_REVIEW_OUTPUT_INVALID";receipt.verdict="review";receipt.status="unavailable";receipt.decisionSha256=decisionIdentity(receipt);exit=3;}
 process.stdout.write(JSON.stringify(receipt)+"\n");return exit;
}
if(require.main===module)run().then(code=>{process.exitCode=code;}).catch(()=>{process.stderr.write("Protected PR runner unavailable\n");process.exitCode=3;});
module.exports={run};
