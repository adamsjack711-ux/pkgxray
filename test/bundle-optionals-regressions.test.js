"use strict";
// Frozen harmless contract variants, not independent specimens/platform proof.
const test=require("node:test"),assert=require("node:assert/strict");
const fs=require("node:fs/promises"),path=require("node:path"),os=require("node:os"),crypto=require("node:crypto");
const {execFileSync}=require("node:child_process");
const bundle=require("../src/bundle"),{verifyInstalled}=require("../src/install"),artifact=require("../src/artifact"),{DEFAULTS}=require("../src/config");
const contract=require("../ci/npm-optional-contract-v1/supplement-v1.1.json");
const MODEL="npm-complete-optionals-v1",hash=b=>crypto.createHash("sha256").update(b).digest("hex");
const entry=(name,extra={})=>({version:"1.0.0",resolved:`https://registry.fixture/${name}.tgz`,integrity:"sha512-"+Buffer.alloc(64).toString("base64"),...extra});
async function fixture(t){
 const root=await fs.mkdtemp(path.join(os.tmpdir(),"pkgxray-optionals-regression-"));t.after(()=>fs.rm(root,{recursive:true,force:true}));
 const project=path.join(root,"project");await fs.mkdir(project);
 const manifest={name:"inert-root",version:"1.0.0",optionalDependencies:{leaf:"1.0.0"}},lock={lockfileVersion:3,packages:{"":structuredClone(manifest),"node_modules/leaf":entry("leaf",{optional:true})}};
 const issuedAt=new Date(Date.now()-1000).toISOString(),validUntil=new Date(Date.now()+3600000).toISOString();
 const policy={schemaVersion:1,version:"fixture",issuedAt,validUntil,allowedRegistries:["https://registry.fixture"],scannerBuilds:[artifact.BUILD_ID],deniedNames:[],revokedArtifacts:[],approvalMaxAgeSeconds:3600,scannerConfig:structuredClone(DEFAULTS),dependencyModel:MODEL};
 const policyFile=path.join(root,"policy.json"),key=crypto.generateKeyPairSync("ed25519"),keyFile=path.join(root,"private.pem"),evidenceFile=path.join(root,"evidence.json"),trustFile=path.join(root,"trust.json");
 await fs.writeFile(keyFile,key.privateKey.export({type:"pkcs8",format:"pem"}),{mode:0o600});
 await fs.writeFile(evidenceFile,JSON.stringify({schemaVersion:1,issuedAt,validUntil,packages:{"leaf@1.0.0":{issuedAt,validUntil,vulnerabilities:[]}}}));
 await fs.writeFile(trustFile,JSON.stringify({schemaVersion:1,issuedAt,validUntil,revokedBundles:[],signers:{fixture:{status:"active",issuedAt,validUntil,publicKey:key.publicKey.export({type:"spki",format:"pem"})}}}));
 const write=async()=>{await fs.writeFile(path.join(project,"package.json"),JSON.stringify(manifest));await fs.writeFile(path.join(project,"package-lock.json"),JSON.stringify(lock));await fs.writeFile(policyFile,JSON.stringify(policy));};
 await write();return{root,project,manifest,lock,policy,policyFile,key,keyFile,evidenceFile,trustFile,write};
}
async function supported(f){
 try{return await bundle.inputs(f.project,f.policy);}catch(error){
  if(error.reason==="UNSUPPORTED_INPUT"){const e=new Error("Complete-optionals capability prerequisite unavailable; baseline feature coverage is unsupported, not a passed refusal.");e.code="OPTIONAL_CAPABILITY_UNSUPPORTED";throw e;}throw error;
 }
}
function required(f){delete f.manifest.optionalDependencies;f.manifest.dependencies={leaf:"1.0.0"};f.lock.packages[""]=structuredClone(f.manifest);delete f.lock.packages["node_modules/leaf"].optional;}
function sharedDev(f){
 delete f.manifest.dependencies;f.manifest.devDependencies={leaf:"1.0.0"};f.manifest.optionalDependencies={parent:"1.0.0"};f.lock.packages[""]=structuredClone(f.manifest);
 f.lock.packages["node_modules/leaf"]=entry("leaf",{devOptional:true});f.lock.packages["node_modules/parent"]=entry("parent",{optional:true,dependencies:{leaf:"1.0.0"}});
}
function mutate(f,item){
 const targets={root:f.manifest,"lock-root":f.lock.packages[""],"lock-dependency":f.lock.packages["node_modules/leaf"]};
 targets[item.layer][item.field]=structuredClone(item.value);
}
async function archive(f,metadata={}){
 const packageDir=path.join(f.root,"archive-source/package");await fs.mkdir(packageDir,{recursive:true});
 await fs.writeFile(path.join(packageDir,"package.json"),JSON.stringify({name:"leaf",version:"1.0.0",license:"MIT",dependencies:{},...metadata}));
 await fs.writeFile(path.join(packageDir,"index.js"),"module.exports=42;\n");
 const tar=path.join(f.root,"leaf.tgz");execFileSync("tar",["-czf",tar,"-C",path.dirname(packageDir),"package"],{stdio:"pipe"});
 f.lock.packages["node_modules/leaf"].integrity="sha512-"+crypto.createHash("sha512").update(await fs.readFile(tar)).digest("base64");await f.write();return tar;
}
async function prepared(f,metadata={}){
 const tar=await archive(f,metadata),client=require("../src/http-client"),original=client.downloadFile;
 client.downloadFile=async(url,target)=>{assert.equal(url,"https://registry.fixture/leaf.tgz");await fs.copyFile(tar,target);};
 const output=path.join(f.root,"bundle");
 try{await bundle.prepare({project:f.project,bundle:output,policy:f.policyFile,evidence:f.evidenceFile,key:f.keyFile,signer:"fixture"});return output;}
 finally{client.downloadFile=original;}
}
async function rejects(action,reason){await assert.rejects(action,e=>e.reason===reason);}

assert.equal(contract.cases.length,contract.caseCount);
for(const item of contract.cases)test(`${item.id} ${item.kind} ${item.layer||item.variant||item.model||""} ${item.field||item.flag||""}`,async t=>{
 if(item.kind==="strict-completeness"||item.kind==="legacy-default-preserved"){
  const root=await fs.mkdtemp(path.join(os.tmpdir(),"pkgxray-optionals-tree-"));t.after(()=>fs.rm(root,{recursive:true,force:true}));await fs.mkdir(path.join(root,"node_modules"));
  const bytes=Buffer.from("inert approved bytes\n"),parent={location:"node_modules/parent",entry:{optional:true},files:new Map([["index.js",hash(bytes)]])};
  const packages=[parent];
  if(item.variant!=="optional-node"&&item.kind!=="legacy-default-preserved"){
   await fs.mkdir(path.join(root,parent.location));
   if(item.variant!=="optional-file")await fs.writeFile(path.join(root,parent.location,"index.js"),bytes);
  }
  if(item.variant==="optional-required-descendant")packages.push({location:"node_modules/parent/node_modules/child",entry:{optional:true},files:new Map([["index.js",hash(bytes)]])});
  if(item.kind==="legacy-default-preserved")assert.equal((await verifyInstalled(root,packages)).skipped.length,item.expected.skippedPackages);
  else await rejects(()=>verifyInstalled(root,packages,{requireCompleteTree:true}),item.expected.reason);
  return;
 }
 const f=await fixture(t);
 if(item.kind==="model-isolation-accept"||item.kind==="model-isolation-reject"){
  if(item.kind==="model-isolation-accept")required(f);
  if(item.model==="ordinary")delete f.policy.dependencyModel;else f.policy.dependencyModel=item.model;
  await f.write();
  if(item.kind==="model-isolation-accept")assert.equal((await bundle.inputs(f.project,f.policy)).packages.length,item.expected.selectedPackages);
  else await rejects(()=>bundle.inputs(f.project,f.policy),item.expected.reason);
  return;
 }
 await supported(f);
 if(item.kind==="unsupported-metadata"||item.kind==="peer-intersection"){
  if(item.layer==="archive"){
   await rejects(()=>prepared(f,{[item.field]:structuredClone(item.value)}),item.expected.reason);
   await assert.rejects(fs.stat(path.join(f.root,"bundle")),{code:"ENOENT"});
  }else{mutate(f,item);await f.write();await rejects(()=>bundle.inputs(f.project,f.policy),item.expected.reason);}
 }else if(item.kind==="malformed-flag"){
  f.lock.packages["node_modules/leaf"][item.flag]=structuredClone(item.value);await f.write();await rejects(()=>bundle.inputs(f.project,f.policy),item.expected.reason);
 }else if(item.kind==="shared-dev-positive"){
  sharedDev(f);await f.write();assert.equal((await supported(f)).packages.length,item.expected.selectedPackages);
 }else if(item.kind==="role-mismatch"){
  if(item.variant.startsWith("shared-dev"))sharedDev(f);else if(item.variant.startsWith("required"))required(f);
  const node=f.lock.packages["node_modules/leaf"];
  if(item.variant==="shared-dev-missing-devOptional")delete node.devOptional;
  else if(item.variant==="shared-dev-wrong-optional")node.optional=true;
  else node.devOptional=true;
  await f.write();await rejects(()=>bundle.inputs(f.project,f.policy),item.expected.reason);
 }else if(item.kind==="model-tamper"){
  const output=await prepared(f),manifestFile=path.join(output,"manifest.json"),envelope=JSON.parse(await fs.readFile(manifestFile,"utf8"));
  if(item.variant==="removed")delete envelope.body.dependencyModel;else envelope.body.dependencyModel="npm-required-peers-v1";
  await fs.writeFile(manifestFile,JSON.stringify(bundle.signed(envelope.body,"fixture",f.key.privateKey)));
  await rejects(()=>bundle.verify({project:f.project,bundle:output,policy:f.policyFile,trust:f.trustFile}),item.expected.reason);
 }else assert.fail("Unknown frozen case kind");
});
