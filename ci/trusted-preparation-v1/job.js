"use strict";
// Private signing-job boundary. This is not an install or PR approval command.
const fs=require("node:fs/promises"),sync=require("node:fs"),os=require("node:os"),path=require("node:path");
const CONTEXT="PREP_CONTEXT_INVALID";
function fail(reason=CONTEXT){const error=new Error(reason);error.reason=reason;throw error;}
const SOURCES=["identity.js","prepare.js","public-documents.js","job.js","entrypoint.sh"];
const VIRTUAL=Object.freeze({"/tmp":"tmpfs","/proc":"proc","/proc/bus":"proc","/proc/fs":"proc","/proc/irq":"proc","/proc/sys":"proc","/proc/sysrq-trigger":"proc","/proc/acpi":"tmpfs","/proc/interrupts":"tmpfs","/proc/kcore":"tmpfs","/proc/keys":"tmpfs","/proc/latency_stats":"tmpfs","/proc/scsi":"tmpfs","/proc/timer_list":"tmpfs","/dev":"tmpfs","/dev/pts":"devpts","/dev/mqueue":"mqueue","/dev/shm":"tmpfs","/sys":"sysfs","/sys/fs/cgroup":"cgroup2","/sys/firmware":"tmpfs"});
const ROOTS=["/scanner","/preparer","/prep"];
function decoded(value){return value.replace(/\\([0-7]{3})/g,(_,octal)=>String.fromCharCode(parseInt(octal,8)));}
function field(status,name){const rows=status.split("\n").filter(line=>line.startsWith(name+":"));if(rows.length!==1)fail();return rows[0].slice(name.length+1).trim();}
function validateRuntime(input){
 if(!input||input.platform!=="linux"||input.execPath!=="/usr/local/bin/node"||!Array.isArray(input.argv)||input.argv.length!==2||input.argv[1]!=="/preparer/job.js"||!Array.isArray(input.execArgv)||input.execArgv.length)fail();
 if(!Number.isSafeInteger(input.uid)||!Number.isSafeInteger(input.gid)||input.uid<=0||input.gid<=0||typeof input.status!=="string"||input.status.length>1024*1024)fail();
 for(const [name,expected]of [["Uid",input.uid],["Gid",input.gid]]){const values=field(input.status,name).split(/\s+/);if(values.length!==4||values.some(v=>!/^\d+$/.test(v)||Number(v)!==expected))fail();}
 for(const name of ["CapEff","CapPrm","CapInh","CapBnd","CapAmb"]){const value=field(input.status,name);if(value.length!==16||!/^0+$/.test(value))fail();}
 if(field(input.status,"NoNewPrivs")!=="1")fail();
 const env=input.env;if(!env||JSON.stringify(Object.keys(env).sort())!==JSON.stringify(["HOME","LANG","PATH"])||env.PATH!=="/usr/local/bin:/usr/bin:/bin"||env.HOME!=="/tmp"||env.LANG!=="C")fail();
 if(!input.networkInterfaces||typeof input.networkInterfaces!=="object"||Array.isArray(input.networkInterfaces)||JSON.stringify(Object.keys(input.networkInterfaces))!==JSON.stringify(["lo"])||!Array.isArray(input.networkInterfaces.lo))fail();
 if(typeof input.mountinfo!=="string"||!input.mountinfo.trim()||input.mountinfo.length>1024*1024)fail();
 const mounts=[],seen=new Set();
 for(const line of input.mountinfo.trim().split("\n")){
  const p=line.split(" "),separator=p.indexOf("-");if(p.length<10||separator<6||!p[separator+1]||!/^\d+$/.test(p[0])||!/^\d+$/.test(p[1]))fail();
  const at=decoded(p[4]);if(!at.startsWith("/")||path.posix.normalize(at)!==at||seen.has(at)||/[\0\r\n]/.test(at))fail();seen.add(at);
  const options=p[5].split(",");if(options.includes("ro")===options.includes("rw"))fail();
  mounts.push({at,readOnly:options.includes("ro"),type:p[separator+1]});
 }
 const allowed=new Set(["/","/output",...ROOTS,"/etc/hosts","/etc/hostname","/etc/resolv.conf",...Object.keys(VIRTUAL)]);
 if(mounts.some(m=>!allowed.has(m.at)||(Object.hasOwn(VIRTUAL,m.at)&&m.type!==VIRTUAL[m.at])))fail();
 for(const root of ["/",...ROOTS])if(!mounts.some(m=>m.at===root&&m.readOnly))fail();
 for(const root of ["/output","/tmp"])if(!mounts.some(m=>m.at===root&&!m.readOnly))fail();
 return {uid:input.uid,gid:input.gid};
}
async function regular(file,max=8*1024*1024){
 const initial=await fs.lstat(file);if(!initial.isFile()||initial.isSymbolicLink()||initial.nlink!==1||initial.size>max)fail();
 const fd=await fs.open(file,sync.constants.O_RDONLY|sync.constants.O_NOFOLLOW|sync.constants.O_NONBLOCK);
 try{const stat=await fd.stat();if(!stat.isFile()||stat.nlink!==1||stat.ino!==initial.ino||stat.dev!==initial.dev||stat.size>max)fail();const chunks=[];let total=0;while(true){const buffer=Buffer.alloc(65536),{bytesRead}=await fd.read(buffer,0,buffer.length,null);if(!bytesRead)break;total+=bytesRead;if(total>max)fail();chunks.push(buffer.subarray(0,bytesRead));}return Buffer.concat(chunks);}finally{await fd.close();}
}
async function directory(file){const stat=await fs.lstat(file);if(!stat.isDirectory()||stat.isSymbolicLink()||await fs.realpath(file)!==file)fail();return stat;}
async function boundary(){
 const actor=validateRuntime({platform:process.platform,argv:process.argv,execPath:process.execPath,execArgv:process.execArgv,env:process.env,uid:process.getuid?.(),gid:process.getgid?.(),status:await fs.readFile("/proc/self/status","utf8"),mountinfo:await fs.readFile("/proc/self/mountinfo","utf8"),networkInterfaces:os.networkInterfaces()});
 for(const root of ROOTS)await directory(root);
 const output=await directory("/output");if(output.uid!==actor.uid||(output.mode&0o777)!==0o700)fail();
 const names=await fs.readdir("/output");if(names.some(name=>name!=="preparation.trace"))fail("PREP_OUTPUT_INVALID");
 if(names.includes("preparation.trace")){const trace=await fs.lstat("/output/preparation.trace");if(!trace.isFile()||trace.isSymbolicLink()||trace.nlink!==1||trace.uid!==actor.uid||(trace.mode&0o077)!==0)fail();}
 const privateDir=await directory("/prep/private");if(privateDir.uid!==actor.uid||(privateDir.mode&0o077)!==0||JSON.stringify((await fs.readdir("/prep/private")).sort())!==JSON.stringify(["signing.key"]))fail();
 const key=await fs.lstat("/prep/private/signing.key");if(!key.isFile()||key.isSymbolicLink()||key.nlink!==1||key.uid!==actor.uid||(key.mode&0o177)!==0||key.size>16384)fail();
 if(!(await regular("/usr/local/libexec/pkgxray-trusted-prepare")).equals(await regular("/preparer/entrypoint.sh")))fail();
 for(const name of SOURCES)if(!(await regular(`/preparer/${name}`)).equals(await regular(`/scanner/ci/trusted-preparation-v1/${name}`)))fail();
}
function planChecked(value){
 const keys=["schemaVersion","repositoryId","baseCommit","headCommit","signerId","scannerBuildId","controllerBuildId","preparerBuildId"].sort();
 if(!value||typeof value!=="object"||Array.isArray(value)||JSON.stringify(Object.keys(value).sort())!==JSON.stringify(keys)||value.schemaVersion!==1||typeof value.repositoryId!=="string"||value.repositoryId.length>201||/[^\x21-\x7e]/.test(value.repositoryId)||!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(value.repositoryId)||typeof value.signerId!=="string"||value.signerId.length>80||!/^[A-Za-z0-9_.-]+$/.test(value.signerId))fail("PREP_PLAN_INVALID");
 for(const field of ["baseCommit","headCommit","scannerBuildId","controllerBuildId","preparerBuildId"]){const length=field.endsWith("Commit")?40:64;if(typeof value[field]!=="string"||value[field].length!==length||!/^[a-f0-9]+$/.test(value[field]))fail("PREP_PLAN_INVALID");}
 return value;
}
async function run(){
 let receipt={schemaVersion:1,reason:CONTEXT,advisoryOnly:true,evidenceOnly:true,installationApproved:false},exit=3,producing=false;
 try{
  await boundary();
  const planBytes=await regular("/prep/operator/plan.json"),plan=planChecked(JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(planBytes)));
  // This helper is mounted trusted controller code. Scanner/producer code is
  // not imported until all three independently expected byte identities match.
  const identity=require("/scanner/ci/trusted-preparation-v1/identity");
  if(identity.scannerBuildId("/scanner")!==plan.scannerBuildId||identity.controllerBuildId("/scanner")!==plan.controllerBuildId||identity.preparerBuildId("/scanner")!==plan.preparerBuildId)fail();
  const core=require("/scanner/src/change-snapshot");
  const strict=planChecked(core.parseJson(await regular("/prep/operator/plan.json")));
  if(core.canonical(strict)!==core.canonical(plan)||!(await regular("/prep/operator/plan.json")).equals(planBytes))fail("PREP_PLAN_INVALID");
  producing=true;
  const result=await require("/scanner/ci/trusted-preparation-v1/prepare").prepareKit({inputRoot:"/prep",output:"/output/kit"});
  if(result?.reason!=="PREP_KIT_CREATED"||result.status!=="prepared"||result.advisoryOnly!==true||result.evidenceOnly!==true||result.installationApproved!==false||typeof result.receiptSha256!=="string"||result.receiptSha256.length!==64||identity.preparationReceiptIdentity(result)!==result.receiptSha256)fail();
  receipt=result;exit=0;
 }catch(error){if(producing){try{await fs.rm("/output/kit",{recursive:true,force:true});}catch{/* A refused job never reports a publication success. */}}const known=new Set([CONTEXT,"PREP_PLAN_INVALID","PREP_INPUT_INVALID","PREP_ARTIFACT_INVALID","PREP_EVIDENCE_INVALID","PREP_SCAN_INCOMPLETE","PREP_TRUST_INVALID","PREP_PUBLIC_INVALID","PREP_OUTPUT_INVALID","PREP_IDENTITY_INVALID"]);receipt={schemaVersion:1,reason:known.has(error?.reason)?error.reason:CONTEXT,advisoryOnly:true,evidenceOnly:true,installationApproved:false};}
 process.stdout.write(JSON.stringify(receipt)+"\n");return exit;
}
if(require.main===module)run().then(code=>{process.exitCode=code;}).catch(()=>{process.stdout.write(JSON.stringify({schemaVersion:1,reason:CONTEXT,advisoryOnly:true,evidenceOnly:true,installationApproved:false})+"\n");process.exitCode=3;});
module.exports={run,validateRuntime,boundary};
