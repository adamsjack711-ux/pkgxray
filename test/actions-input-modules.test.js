"use strict";
const test = require("node:test"), assert = require("node:assert/strict"), fs = require("node:fs/promises"), path = require("node:path"), os = require("node:os");
const { collectActionInputModules } = require("../src/actions-input-modules"), { discoverActionInputImports } = require("../src/actions-input-flows");
const { selectedActionSources } = require("../src/actions-input-bindings"), { verifyGitObjectProof, getVerifiedGitSourceIdentity } = require("../src/git-object-proof");
const { gitProofFixture } = require("./helpers/git-proof-fixture");
const limits = { maxFiles:100,maxFileBytes:256*1024,maxTotalBytes:4*1024*1024 };
async function setup(t, extras = {}, main = "const helper=require('./helper.cjs');") {
  const parent = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), "pkgxray-input-modules-"))), root = path.join(parent, "root"); await fs.mkdir(root, { mode:0o700 }); t.after(() => fs.rm(parent, { recursive:true,force:true }));
  const files = { "action.yml":"runs:\n  using: node20\n  main: main.cjs\n", "main.cjs":main, "helper.cjs":"module.exports = function(value){ return value; };\n", ...extras };
  for (const [file,text] of Object.entries(files)) { await fs.mkdir(path.dirname(path.join(root,file)),{recursive:true});await fs.writeFile(path.join(root,file),text); }
  const capture = { sourceFiles:{"action.yml":files["action.yml"],"main.cjs":files["main.cjs"]},metadataRoles:new Map([["action.yml","action"]]),runtimeReferences:[{file:"action.yml",target:"main.cjs",kind:"javascript",status:"collected"}],moduleSources:new Map(),completeSourceFiles:new Set(["action.yml","main.cjs"]),truncatedSourceFiles:new Set() };
  const proof = gitProofFixture(files); let actual; const events=[];
  const verifyBatch = async () => { const selectedSources=selectedActionSources(capture); actual=verifyGitObjectProof({expectedRevision:proof.expectedRevision,proof:proof.proof,selectedSources});events.push({kind:"verify",files:Object.keys(selectedSources)});return actual; };
  const discover = async (sources, options) => { for(const[file,text]of Object.entries(sources))assert.ok(getVerifiedGitSourceIdentity(actual,file,text),"unverified source reached parser");events.push({kind:"parse",files:Object.keys(sources)});return discoverActionInputImports(sources,options); };
  return {root,parent,files,capture,proof,events,verifyBatch,discover,options:{limits,deadline:Date.now()+15000,verifyBatch,discover}};
}
test("cumulative original-byte verification precedes each parser batch and candidates stay private conditional imports",async t=>{
  const f=await setup(t), result=await collectActionInputModules(f.root,f.capture,f.options);
  assert.equal(result.moduleReferences[0].status,"collected");assert.equal(result.moduleReferences[0].target,"helper.cjs");assert.equal(f.capture.moduleSources.get("helper.cjs"),f.files["helper.cjs"]);
  const parse=f.events.findIndex(event=>event.kind==="parse"&&event.files.includes("helper.cjs"));assert.ok(parse>0);assert.ok(f.events.slice(0,parse).some(event=>event.kind==="verify"&&event.files.includes("helper.cjs")));
  assert.ok(result.moduleFormats.every(row=>row.format==="cjs"));assert.ok(!Object.hasOwn(f.capture.sourceFiles,"helper.cjs"));
});
test("import mismatch and missing proof tree never permit the affected source parser",async t=>{
  const f=await setup(t);await fs.writeFile(path.join(f.root,"helper.cjs"),"module.exports = 'changed inert bytes';");
  await assert.rejects(collectActionInputModules(f.root,f.capture,f.options),error=>error.code==="GIT_PROOF_BLOB_HASH");assert.equal(f.events.some(event=>event.kind==="parse"&&event.files.includes("helper.cjs")),false);
});
test("module format uses verified nearest package boundary and holds outside-root or ambiguous JS context",async t=>{
  for(const [config,expected]of [["{\"type\":\"commonjs\"}","cjs"],["{\"type\":\"module\"}","esm"],["{\"name\":\"inert\"}","cjs"]]){
    const f=await setup(t,{"helper.js":"const inert = 1;","package.json":config},"require('./helper.js');"),result=await collectActionInputModules(f.root,f.capture,f.options);
    assert.equal(result.moduleFormats.find(row=>row.file==="helper.js").format,expected);assert.ok(f.capture.moduleSources.has("package.json"));
  }
  const f=await setup(t,{"helper.js":"module.exports=1;"},"require('./helper.js');");await fs.writeFile(path.join(f.parent,"package.json"),'{"type":"module"}');
  const original=fs.open;let outside=0;fs.open=async function(file,...args){if(file===path.join(f.parent,"package.json")){outside++;assert.fail("outside-root package read");}return original.call(this,file,...args);};
  try{const result=await collectActionInputModules(f.root,f.capture,f.options);assert.equal(result.moduleFormats.find(row=>row.file==="helper.js").format,"unknown");assert.ok(result.gaps.some(gap=>gap.kind==="outside-root-package-context"));}finally{fs.open=original;}assert.equal(outside,0);
});
test("package bytes and namespaces verify before JSON interpretation; unprovided trees are not absence",async t=>{
  const f=await setup(t,{"helper.js":"module.exports=1;","package.json":'{"type":"commonjs"}'},"require('./helper.js');");await fs.writeFile(path.join(f.root,"package.json"),"{invalid mismatched JSON");
  const originalJSON = JSON.parse; let parsedMismatched = false; JSON.parse = function(text, ...args) { if (text === "{invalid mismatched JSON") parsedMismatched = true; return originalJSON.call(this,text,...args); };
  try { await assert.rejects(collectActionInputModules(f.root,f.capture,f.options),error=>error.code==="GIT_PROOF_BLOB_HASH"); } finally { JSON.parse = originalJSON; }
  assert.equal(parsedMismatched,false);
  const g=await setup(t,{"pkg/package.json":'{"main":"index.cjs"}',"pkg/index.cjs":"module.exports=1;"},"require('./pkg');");g.proof.proof.trees=g.proof.proof.trees.filter(row=>row.oid===g.proof.rootTreeOid);
  const result=await collectActionInputModules(g.root,g.capture,g.options);assert.equal(result.moduleReferences[0].status,"unresolved");assert.ok(result.gaps.some(gap=>gap.kind==="package-namespace-unresolved"));assert.equal(g.capture.moduleSources.has("pkg/package.json"),false);
});
test("exact CJS extension/directory resolution and ESM no-fallback preserve real module lookup roles",async t=>{
  const f=await setup(t,{"helper.js":"module.exports=1;","package.json":'{"type":"commonjs"}'},"require('./helper');");assert.equal((await collectActionInputModules(f.root,f.capture,f.options)).moduleReferences[0].target,"helper.js");
  const g=await setup(t,{"pkg/package.json":'{"main":"entry.cjs"}',"pkg/entry.cjs":"module.exports=1;"},"require('./pkg');");assert.equal((await collectActionInputModules(g.root,g.capture,g.options)).moduleReferences[0].target,"pkg/entry.cjs");
  const h=await setup(t,{"helper.js":"export const inert = 1;","package.json":'{"type":"module"}'},"import './helper';");assert.equal((await collectActionInputModules(h.root,h.capture,h.options)).moduleReferences[0].status,"unresolved");assert.equal(h.capture.moduleSources.has("helper.js"),false);
});
test("unsafe intermediate aliases, parent escapes and sensitive directories are never repaired into captured modules",async t=>{
  for(const request of["./missing/../helper.cjs","../outside.cjs","./.ssh/private.cjs"]){const f=await setup(t,{},`require(${JSON.stringify(request)});`),result=await collectActionInputModules(f.root,f.capture,f.options);assert.equal(result.moduleReferences[0].status,"unresolved");assert.equal(f.capture.moduleSources.size,0);}
});
test("source byte/file budgets and linked module files retain gaps without reading target bodies",async t=>{
  const f=await setup(t),result=await collectActionInputModules(f.root,f.capture,{...f.options,limits:{...limits,maxFiles:2}});assert.equal(result.moduleReferences[0].status,"unresolved");assert.ok(result.gaps.some(gap=>gap.kind==="source-budget"));
  const g=await setup(t),outside=path.join(g.parent,"outside.cjs");await fs.writeFile(outside,g.files["helper.cjs"]);await fs.unlink(path.join(g.root,"helper.cjs"));await fs.link(outside,path.join(g.root,"helper.cjs"));
  let bodyReads=0;const open=fs.open;fs.open=async function(file,...args){if(file===path.join(g.root,"helper.cjs"))bodyReads++;return open.call(this,file,...args);};
  try{const linked=await collectActionInputModules(g.root,g.capture,g.options);assert.equal(linked.moduleReferences[0].status,"unresolved");assert.equal(bodyReads,0);}finally{fs.open=open;}
});
test("verified resolution requires absence evidence and never skips an unavailable earlier Git candidate",async t=>{
  const f=await setup(t,{"helper":"original exact candidate","helper.js":"module.exports=1;","package.json":'{"type":"commonjs"}'} ,"require('./helper');");
  await fs.unlink(path.join(f.root,"helper"));
  const result=await collectActionInputModules(f.root,f.capture,f.options);assert.equal(result.moduleReferences[0].status,"unresolved");assert.equal(f.capture.moduleSources.has("helper.js"),false);
  const g=await setup(t,{"pkg/helper.cjs":"module.exports=1;"},"require('./pkg/helper.cjs');");g.proof.proof.trees=g.proof.proof.trees.filter(row=>row.oid===g.proof.rootTreeOid);
  const unknown=await collectActionInputModules(g.root,g.capture,g.options);assert.equal(unknown.moduleReferences[0].status,"unresolved");assert.ok(unknown.gaps.some(gap=>gap.kind==="module-namespace-unresolved"));assert.equal(g.capture.moduleSources.has("pkg/helper.cjs"),false);
});
test("sensitive literal imports and package main references never open or retain credential-shaped paths",async t=>{
  for(const name of[".npmrc",".pypirc",".envrc","id_rsa","credentials.cjs","private_key"]){
    for(const throughPackage of[false,true]){
      const extras={[name]:"opaque inert sentinel bytes",...(throughPackage?{"pkg/package.json":JSON.stringify({main:`../${name}`})}:{})};
      const f=await setup(t,extras,`require(${JSON.stringify(throughPackage?"./pkg":`./${name}`)});`),open=fs.open;let forbiddenOpens=0;
      fs.open=async function(file,...args){if(file===path.join(f.root,name)){forbiddenOpens++;assert.fail("sensitive candidate body opened");}return open.call(this,file,...args);};
      try{const result=await collectActionInputModules(f.root,f.capture,f.options);assert.equal(result.moduleReferences[0].status,"unresolved");assert.equal(f.capture.moduleSources.has(name),false);}finally{fs.open=open;}
      assert.equal(forbiddenOpens,0);
    }
  }
});
test("literal imports and package main never descend into node_modules under any portable casing",async t=>{
  for(const component of["node_modules","NODE_MODULES"]){for(const throughPackage of[false,true]){
    const target=`${component}/dependency/index.cjs`,f=await setup(t,{[target]:"module.exports = 'inert dependency';",...(throughPackage?{"pkg/package.json":JSON.stringify({main:`../${target}`})}:{})},`require(${JSON.stringify(throughPackage?"./pkg":`./${target}`)});`),open=fs.open,lstat=fs.lstat;let forbidden=0;
    const denied=file=>typeof file==="string"&&file.split(path.sep).some(part=>part.toLowerCase()==="node_modules");
    fs.open=async function(file,...args){if(denied(file)){forbidden++;assert.fail("excluded dependency body opened");}return open.call(this,file,...args);};
    fs.lstat=async function(file,...args){if(denied(file)){forbidden++;assert.fail("excluded dependency path traversed");}return lstat.call(this,file,...args);};
    try{const result=await collectActionInputModules(f.root,f.capture,f.options);assert.equal(result.moduleReferences[0].status,"unresolved");assert.equal(f.capture.moduleSources.has(target),false);}finally{fs.open=open;fs.lstat=lstat;}
    assert.equal(forbidden,0);
  }}
});

test("independent imports reuse captured original snapshots without another read or shared budget charge",async t=>{
  const f=await setup(t,{"helper.cjs":"module.exports=require('./tail.cjs');","tail.cjs":"module.exports=function(value){return value;};"});
  f.capture.sourceFiles["helper.cjs"]=f.files["helper.cjs"];f.capture.completeSourceFiles.add("helper.cjs");
  // Later disk bytes cannot replace the safely captured original snapshot.
  await fs.writeFile(path.join(f.root,"helper.cjs"),"module.exports='later inert disk bytes';");
  const open=fs.open;let helperOpens=0;fs.open=async function(file,...args){if(String(file)===path.join(f.root,"helper.cjs")){helperOpens++;assert.fail("captured helper was reopened");}return open.call(this,file,...args);};
  let result;
  try {result=await collectActionInputModules(f.root,f.capture,{...f.options,limits:{...limits,maxFiles:4,maxTotalBytes:Object.values(f.files).reduce((sum,text)=>sum+Buffer.byteLength(text),0)}});}finally{fs.open=open;}
  assert.equal(helperOpens,0);assert.equal(f.capture.moduleSources.get("helper.cjs"),f.files["helper.cjs"]);assert.equal(f.capture.moduleSources.get("tail.cjs"),f.files["tail.cjs"]);
  assert.equal(result.moduleReferences.filter(ref=>ref.status==="collected").length,2);assert.equal(Object.keys(selectedActionSources(f.capture)).length,4);
  const parsed=f.events.findIndex(event=>event.kind==="parse"&&event.files.includes("helper.cjs"));assert.ok(parsed>0);assert.ok(f.events.slice(0,parsed).some(event=>event.kind==="verify"&&event.files.includes("helper.cjs")));
});
test("cached runtime roots can also be imports without duplicating selected paths or losing proof checks",async t=>{
  const f=await setup(t,{"helper.cjs":"require('./main.cjs');module.exports=1;"});
  f.capture.sourceFiles["helper.cjs"]=f.files["helper.cjs"];f.capture.completeSourceFiles.add("helper.cjs");
  f.capture.runtimeReferences.push({file:"action.yml",target:"helper.cjs",kind:"javascript",status:"collected"});
  const result=await collectActionInputModules(f.root,f.capture,{...f.options,limits:{...limits,maxFiles:3,maxTotalBytes:Object.values(f.files).reduce((sum,text)=>sum+Buffer.byteLength(text),0)}});
  assert.ok(result.moduleReferences.some(ref=>ref.target==="main.cjs"&&ref.status==="collected"));assert.ok(result.moduleReferences.some(ref=>ref.target==="helper.cjs"&&ref.status==="collected"));
  assert.deepEqual(Object.keys(selectedActionSources(f.capture)).sort(),["action.yml","helper.cjs","main.cjs"]);assert.equal(f.capture.moduleSources.get("main.cjs"),f.files["main.cjs"]);
  const bad=await setup(t);bad.capture.sourceFiles["helper.cjs"]="module.exports='different cached bytes';";bad.capture.completeSourceFiles.add("helper.cjs");
  await assert.rejects(collectActionInputModules(bad.root,bad.capture,bad.options),error=>error.code==="GIT_PROOF_BLOB_HASH");assert.equal(bad.events.some(event=>event.kind==="parse"&&event.files.includes("helper.cjs")),false);
});
