"use strict";
// Collector-owned target provenance. No filesystem access or Cargo execution.
const crypto=require("node:crypto");
const path=require("node:path").posix;
const{packageSourceRoles}=require("./cargo-toml-identity");
const{sourceTargetStatus}=require("./cargo-source-references");
const ROLES=Object.freeze(["cargo-build-main","cargo-proc-macro-function"]);
const STATUSES=Object.freeze(["pending","collected","partial","missing","link","special","outside-root","unsupported-path","excluded-path","unresolved-manifest","scope-ambiguous","unreadable","budget","manifest-hash-mismatch","source-hash-mismatch","role-conflict"]);
const FLOWS=Object.freeze(["not-inspected","linked","no-link","unmodeled-entrypoint","abstained","budget","excluded"]);
const sha=value=>crypto.createHash("sha256").update(value).digest("hex");
const PLANS=new WeakMap(),BOUND=new WeakMap();
function createSourceRoleReferences(content,{complete=true,authority=true,buildReferences,files=new Set(),links=new Set(),special=new Set(),scope="local",manifestRead}={}){
 const declaration=complete?packageSourceRoles(content):{kind:"unresolved",procMacro:{kind:"unresolved"}};
 const ledger={scope:scope==="artifact"?"cargo-artifact-declared-source-roles":"cargo-local-declared-source-roles",references:[],manifestSHA256:manifestRead?.sha256,
  manifestTextSHA256:typeof content==="string"?sha(content):null,nativeBehaviorModeled:false,graphResolved:false};
 for(const ref of buildReferences?.references||[]){ledger.references.push({role:ROLES[0],status:authority?ref.status:"scope-ambiguous",...(ref.target?{target:ref.target}:{}),...(ref.declarationSha256?{declarationSha256:ref.declarationSha256}:{}),flowStatus:"not-inspected"});break;}
 if(declaration.procMacro.kind==="path"||declaration.procMacro.kind==="unresolved"){
  const ref={role:ROLES[1],status:"unresolved-manifest",flowStatus:"not-inspected"};ledger.references.push(ref);
  const context=declaration.procMacro.contextCandidate;
  if(typeof context==="string"){
   ref.declarationSha256=sha(context);ref.normalizedDeclarationSha256=sha(path.normalize(context.replace(/\\/g,"/")));
   ref.foldedNormalizedDeclarationSha256=sha(path.normalize(context.replace(/\\/g,"/")).toLowerCase());
  }
  if(declaration.procMacro.kind==="path"){
   const target=declaration.procMacro.value;ref.declarationSha256=sha(target);
   ref.normalizedDeclarationSha256=sha(path.normalize(target.replace(/\\/g,"/")));
   ref.foldedNormalizedDeclarationSha256=sha(path.normalize(target.replace(/\\/g,"/")).toLowerCase());
   const refused=sourceTargetStatus(target);
   if(!authority)ref.status="scope-ambiguous";
   else if(refused)ref.status=refused;
   else{ref.target=target;ref.status=target.split("/").some((_,i,parts)=>links.has(parts.slice(0,i+1).join("/")))?"link":special.has(target)?"special":files.has(target)?"pending":"missing";}
  }
 }
 if(!complete)for(const ref of ledger.references)ref.status="unresolved-manifest";
 PLANS.set(ledger,{manifestSHA256:ledger.manifestSHA256,manifestTextSHA256:ledger.manifestTextSHA256,refs:ledger.references.map(ref=>({reference:ref,role:ref.role,target:ref.target,status:ref.status}))});
 return ledger;
}
function finishSourceRoleReferences(ledger,reads,sourceFiles,prefix=""){
 const plan=PLANS.get(ledger);if(!plan)throw new Error("Invalid collector role ledger");
 BOUND.delete(ledger);
 ledger.manifestSHA256=plan.manifestSHA256;ledger.manifestTextSHA256=plan.manifestTextSHA256;
 const manifest=reads.get("Cargo.toml"),manifestText=sourceFiles[prefix+"Cargo.toml"];
 const originalManifest=manifest?.status==="collected"&&typeof manifestText==="string"&&/^[a-f0-9]{64}$/.test(ledger.manifestSHA256||"")&&
  manifest.sha256===ledger.manifestSHA256&&ledger.manifestTextSHA256===ledger.manifestSHA256&&sha(manifestText)===ledger.manifestSHA256;
 for(const original of plan.refs){
  const ref=original.reference;ref.role=original.role;ref.status=original.status;ref.flowStatus="not-inspected";
  if(original.target)ref.target=original.target;else delete ref.target;
  delete ref.capturedSHA256;delete ref.capturedBytes;delete ref.manifestSHA256;
  if(original.status!=="pending")continue;
  if(!originalManifest){ref.status="manifest-hash-mismatch";continue;}
  const read=reads.get(ref.target),content=sourceFiles[prefix+ref.target];
  ref.status=read?.status||"budget";
  if(ref.status==="collected"){
   if(typeof content!=="string"||sha(content)!==read.sha256||Buffer.byteLength(content)!==read.bytes){ref.status="source-hash-mismatch";continue;}
   ref.capturedSHA256=read.sha256;ref.capturedBytes=read.bytes;ref.manifestSHA256=ledger.manifestSHA256;
  }
 }
 ledger.references=plan.refs.map(item=>item.reference);
 const captured=ledger.references.filter(ref=>ref.status==="collected");
 if(captured.length>1&&captured[0].target===captured[1].target)for(const ref of captured)ref.status="role-conflict";
 BOUND.set(ledger,new Map(ledger.references.filter(ref=>ref.status==="collected").map(ref=>[ref.target,Object.freeze({role:ref.role,sourceSHA256:ref.capturedSHA256,manifestSHA256:ledger.manifestSHA256,reference:ref})])));
 return ledger;
}
function capturedSourceProfiles(ledger,prefix=""){
 return new Map([...(BOUND.get(ledger)||[])].map(([file,profile])=>[prefix+file,profile]));
}
function publicCargoSourceRoles(value){
 if(!value||typeof value!=="object"||Array.isArray(value))return undefined;
 const refs=Array.isArray(value.references)&&value.references.length<=2?value.references:null;
 const valid=(ref)=>ref&&ROLES.includes(ref.role)&&STATUSES.includes(ref.status)&&FLOWS.includes(ref.flowStatus);
 const known=refs&&refs.every(valid);
 return{scope:value.scope==="cargo-artifact-declared-source-roles"?value.scope:"cargo-local-declared-source-roles",referenceCount:known?refs.length:null,
  statusCounts:Object.fromEntries(STATUSES.map(key=>[key,known?refs.filter(ref=>ref.status===key).length:null])),
  roleCounts:Object.fromEntries(ROLES.map(key=>[key,known?refs.filter(ref=>ref.role===key).length:null])),
  flowCounts:Object.fromEntries(FLOWS.map(key=>[key,known?refs.filter(ref=>ref.flowStatus===key).length:null])),
  nativeBehaviorModeled:false,graphResolved:false,buildSelectionVerified:false};
}
module.exports={createSourceRoleReferences,finishSourceRoleReferences,capturedSourceProfiles,publicCargoSourceRoles,ROLES,STATUSES,FLOWS};
