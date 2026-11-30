"use strict";
const test=require("node:test");
const assert=require("node:assert/strict");
const fs=require("node:fs/promises");
const os=require("node:os");
const path=require("node:path");
const {scanLocalSurface}=require("../src/surface-scans");
const {fixtures}=require("./helpers/vsix-fixture");
async function fixture(t) {
  const base=await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(),"pkgxray-path-binding-")));
  t.after(()=>fs.rm(base,{recursive:true,force:true}));
  const inside=path.join(base,"selected"),other=path.join(base,"different");
  const pair=fixtures();
  for(const root of [inside,other]) {
    await fs.mkdir(root);await fs.writeFile(path.join(root,"SKILL.md"),"# Inert source\nExplain the selected files.\n");
    await fs.writeFile(path.join(root,"Cargo.lock"),'version = 3\n[[package]]\nname="sample"\nversion="1.0.0"\nsource="registry+https://github.com/rust-lang/crates.io-index"\n');
    await fs.writeFile(path.join(root,"before.vsix"),pair.old);await fs.writeFile(path.join(root,"after.vsix"),pair.benign);
  }
  return {base,inside,other};
}
async function withResolution(selected,replacement,work) {
  const original=fs.realpath;
  fs.realpath=async(file,...args)=>path.resolve(file)===selected?replacement:original.call(fs,file,...args);
  try {return await work();} finally {fs.realpath=original;}
}
test("host-supplied canonical target constraints reject changed selection before scanning or Jev",async t=>{
  const f=await fixture(t);
  for(const surface of ["actions","skills","rust-go","vsix"]) {
    const leaf=surface==="rust-go"?"Cargo.lock":surface==="vsix"?"after.vsix":"";
    const selected=path.join(f.inside,leaf),replacement=path.join(f.other,leaf);
    await withResolution(selected,replacement,()=>assert.rejects(scanLocalSurface(surface,selected,{
      expectedTargetPath:selected,...(surface==="vsix"?{baselinePath:path.join(f.inside,"before.vsix")}:{}),
      vulnerabilityCheck:false,jevReview:"live",jevOptions:{apiKey:"test-only",request:()=>assert.fail("changed source reached Jev")}
    }),/Authorized source path changed/));
  }
});
test("both VSIX archive paths retain their separately selected canonical identities",async t=>{
  const f=await fixture(t),before=path.join(f.inside,"before.vsix"),after=path.join(f.inside,"after.vsix");
  await withResolution(before,path.join(f.other,"before.vsix"),()=>assert.rejects(scanLocalSurface("vsix",after,{
    expectedTargetPath:after,baselinePath:before,expectedBaselinePath:before,jevReview:"preview"
  }),/Authorized source path changed/));
  const original=fs.realpath;let seen=0;
  fs.realpath=async(file,...args)=>path.resolve(file)===after&&++seen===2?path.join(f.other,"after.vsix"):original.call(fs,file,...args);
  try {await assert.rejects(scanLocalSurface("vsix",after,{baselinePath:before,jevReview:"preview"}),/Authorized archive path changed/);}
  finally {fs.realpath=original;}
});
test("per-surface root normalization cannot replace the wrapper's selected root",async t=>{
  const f=await fixture(t),original=fs.realpath;
  for(const surface of ["actions","skills","rust-go"]) {
    let seen=0;
    fs.realpath=async(file,...args)=>path.resolve(file)===f.inside&&++seen===2?f.other:original.call(fs,file,...args);
    try {await assert.rejects(scanLocalSurface(surface,f.inside,{vulnerabilityCheck:false,jevReview:"preview"}),/Canonical source root changed/);}
    finally {fs.realpath=original;}
  }
  const target=path.join(f.inside,"Cargo.lock");
  await withResolution(f.inside,f.other,()=>assert.rejects(scanLocalSurface("rust-go",target,{vulnerabilityCheck:false}),/Canonical source root changed/));
});
test("explicit CLI-style aliases remain supported while invalid canonical constraints fail",async t=>{
  const f=await fixture(t),alias=path.join(f.base,"selected-alias");
  await fs.symlink(f.inside,alias,process.platform==="win32"?"junction":"dir");
  const scan=await scanLocalSurface("skills",alias);
  assert.equal(scan.report.verdict,"review");assert.ok(scan.sourceFiles["SKILL.md"]);
  for(const expectedTargetPath of [null,false,[],"relative/path"])await assert.rejects(scanLocalSurface("skills",f.inside,{expectedTargetPath}),/Invalid canonical source constraint/);
});
