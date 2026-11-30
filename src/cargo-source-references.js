"use strict";

// Cargo metadata/source inventory only. No Cargo, shell, compiler or target
// source is executed. The bounded package-field reader supplies authority.
const crypto=require("node:crypto");
const path=require("node:path").posix;
const {packageBuildReference}=require("./cargo-toml-identity");
const STATUSES=Object.freeze(["collected","partial","missing","link","special","outside-root","unsupported-path","excluded-path","unresolved-manifest","scope-ambiguous","unreadable","budget","artifact-not-admitted"]);
const sha=value=>crypto.createHash("sha256").update(value).digest("hex");
function sensitivePath(value) {
  const parts=value.split("/");
  return parts.some(p=>/^(?:\.aws|\.ssh|\.kube|\.docker|\.gnupg)$/i.test(p)||/^\.env/i.test(p)||
    /^(?:\.npmrc|\.pypirc|credentials(?:\..*)?|id_(?:rsa|dsa|ecdsa|ed25519)(?:\..*)?|private[-_]?key(?:\..*)?)$/i.test(p)||
    /\.(?:pem|key|p12|pfx|ppk|jks|keystore)$/i.test(p));
}
function targetStatus(value) {
  if(typeof value!=="string"||!value)return "unsupported-path";
  if(value.startsWith("/")||value.startsWith("\\\\")||/^[A-Za-z]:/.test(value))return "outside-root";
  if(value.length>1024||/[\\:\x00-\x20\x7f]/.test(value))return "unsupported-path";
  const parts=value.split("/");
  if(parts.includes(".."))return "outside-root";
  if(parts.length>32||parts.some(p=>!p||p==="."))return "unsupported-path";
  if(sensitivePath(value)||parts.some(p=>p.startsWith(".")||["target","vendor","node_modules"].includes(p)||
    /^(?:credentials(?:\..*)?|id_(?:rsa|dsa|ecdsa|ed25519)(?:\..*)?)$/i.test(p)))return "excluded-path";
  if(parts.some(p=>!/^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(p)||/[.]$/.test(p)||
    /^(?:con|prn|aux|nul|com[0-9]|lpt[0-9])(?:\.|$)/i.test(p)))return "excluded-path";
  return null;
}
function createBuildReferences(content,{complete=true,files=new Set(),links=new Set(),special=new Set(),scope="local"}={}) {
  const declaration=complete?packageBuildReference(content,{context:true}):{kind:"unresolved"};
  const coverage={scope:scope==="artifact"?"cargo-artifact-package-build-source":"local-root-package-build-source",complete:true,
    declarationMode:declaration.kind,references:[],nativeBehaviorModeled:false,graphResolved:false};
  if(["disabled","no-package"].includes(declaration.kind)||declaration.kind==="absent"&&!files.has("build.rs"))return coverage;
  const ref={kind:"cargo-build-script",status:"unresolved-manifest"};coverage.references.push(ref);
  function contextHashes(target) {
    ref.declarationSha256=sha(target);
    // Context-only lexical aliases suppress wrong-language proofs for bytes
    // already inventoried, but never admit or open a refused source path.
    ref.normalizedDeclarationSha256=sha(path.normalize(target.replace(/\\/g,"/")));
    ref.foldedNormalizedDeclarationSha256=sha(path.normalize(target.replace(/\\/g,"/")).toLowerCase());
  }
  if(declaration.kind==="unresolved") {
    if(typeof declaration.contextCandidate==="string")contextHashes(declaration.contextCandidate);
    coverage.complete=false;return coverage;
  }
  const target=declaration.kind==="path"?declaration.value:"build.rs";
  contextHashes(target);
  const refused=targetStatus(target);
  if(refused)ref.status=refused;
  else {
    ref.target=target;
    if(target.split("/").some((_,i,parts)=>links.has(parts.slice(0,i+1).join("/"))))ref.status="link";
    else if(special.has(target))ref.status="special";
    else ref.status=files.has(target)?"pending":"missing";
  }
  coverage.complete=false;
  return coverage;
}
function finishBuildReferences(coverage,reads,{artifact=false}={}) {
  for(const ref of coverage.references) {
    if(ref.status!=="pending")continue;
    const read=reads.get(ref.target);
    if(read) {
      ref.status=read.status;
      if(read.sha256)ref.capturedSHA256=read.sha256;
      if(Number.isSafeInteger(read.bytes))ref.capturedBytes=read.bytes;
    } else ref.status=artifact?"artifact-not-admitted":"budget";
  }
  coverage.complete=coverage.references.every(ref=>ref.status==="collected");
  coverage.statusCounts=Object.fromEntries(STATUSES.map(status=>[status,coverage.references.filter(ref=>ref.status===status).length]));
  return coverage;
}
function publicCargoBuildReferences(value) {
  if(!value||typeof value!=="object"||Array.isArray(value))return undefined;
  const count=n=>Number.isSafeInteger(n)&&n>=0&&n<=1?n:null;
  const referenceCount=count(value.references?.length),statusCounts=Object.fromEntries(STATUSES.map(status=>[status,count(value.statusCounts?.[status])]));
  return {scope:value.scope==="cargo-artifact-package-build-source"?value.scope:"local-root-package-build-source",
    complete:value.complete===true&&referenceCount!==null&&statusCounts.collected===referenceCount&&STATUSES.every(status=>status==="collected"||statusCounts[status]===0),
    referenceCount,statusCounts,
    nativeBehaviorModeled:false,graphResolved:false};
}
function nativeBuildSources(coverage,filenames,prefix="") {
  const hashes=new Set((coverage?.references||[]).flatMap(ref=>[ref.declarationSha256,ref.normalizedDeclarationSha256,ref.foldedNormalizedDeclarationSha256]).filter(Boolean));
  return filenames.filter(file=>file.startsWith(prefix)&&(hashes.has(sha(file.slice(prefix.length)))||hashes.has(sha(file.slice(prefix.length).toLowerCase()))));
}
module.exports={createBuildReferences,finishBuildReferences,publicCargoBuildReferences,sensitivePath,nativeBuildSources,sourceTargetStatus:targetStatus};
