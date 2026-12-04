"use strict";
const test=require("node:test");
const assert=require("node:assert/strict");
const fs=require("node:fs/promises");
const os=require("node:os");
const path=require("node:path");
const {scanLocalSurface}=require("../src/surface-scans");
const {fixtures}=require("./helpers/vsix-fixture");
const {readVsixBytes}=require("../src/vsix/archive");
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
test("VSIX target and separate-parent baseline cannot retarget ancestors between normalization and descriptor open",async t=>{
  for(const side of ["target","baseline"]) {
    const f=await fixture(t);
    const before=path.join(side==="baseline"?f.inside:f.other,"before.vsix");
    const after=path.join(side==="target"?f.inside:f.other,"after.vsix");
    const selected=side==="target"?after:before,held=path.join(f.base,"held");
    const original=fs.open;let swapped=false,readCalls=0;
    fs.open=async(file,...args)=>{
      if(!swapped&&path.resolve(file)===selected) {
        swapped=true;await fs.rename(f.inside,held);await fs.symlink(f.other,f.inside,process.platform==="win32"?"junction":"dir");
        const handle=await original.call(fs,file,...args),read=handle.read.bind(handle);
        handle.read=async(...values)=>{readCalls++;return read(...values);};
        return handle;
      }
      return original.call(fs,file,...args);
    };
    try {await assert.rejects(scanLocalSurface("vsix",after,{baselinePath:before,expectedTargetPath:after,expectedBaselinePath:before}),/VSIX canonical source changed/);}
    finally {fs.open=original;}
    assert.equal(swapped,true,side);assert.equal(readCalls,0,side+" read replacement bytes before detecting the changed ancestor");
  }
});
test("VSIX descriptor post-read canonical check detects persistent ancestor changes while binding already-open bytes",async t=>{
  const f=await fixture(t),target=path.join(f.inside,"after.vsix"),held=path.join(f.base,"held"),original=fs.open,originalRealpath=fs.realpath;
  // Keep both path observations on the same inode so the new canonical check,
  // rather than the preexisting inode guard, detects this parent replacement.
  await fs.unlink(path.join(f.other,"after.vsix"));await fs.link(target,path.join(f.other,"after.vsix"));
  let swapped=false;
  // Windows denies renaming a directory containing this open file. Model the
  // changed canonical observation while retaining the same inode instead.
  fs.realpath=async(file,...args)=>process.platform==="win32"&&swapped&&path.resolve(file)===target
    ? path.join(f.other,"after.vsix") : originalRealpath.call(fs,file,...args);
  fs.open=async(file,...args)=>{
    const handle=await original.call(fs,file,...args);
    if(path.resolve(file)===target) {
      const read=handle.read.bind(handle);
      handle.read=async(...values)=>{
        const result=await read(...values);
        if(!swapped){swapped=true;if(process.platform!=="win32"){await fs.rename(f.inside,held);await fs.symlink(f.other,f.inside,"dir");}}
        return result;
      };
    }
    return handle;
  };
  try {await assert.rejects(readVsixBytes(target,{expectedPath:target}),/VSIX changed while reading/);}
  finally {fs.open=original;fs.realpath=originalRealpath;}
  assert.equal(swapped,true);
});
test("capture's selected canonical path survives the reader's own initial normalization",async t=>{
  const f=await fixture(t),after=path.join(f.inside,"after.vsix"),before=path.join(f.other,"before.vsix"),held=path.join(f.base,"held");
  const original=fs.realpath;let seen=0,swapped=false;
  fs.realpath=async(file,...args)=>{
    if(path.resolve(file)===after&&++seen===3) {
      swapped=true;await fs.rename(f.inside,held);await fs.symlink(f.other,f.inside,process.platform==="win32"?"junction":"dir");
    }
    return original.call(fs,file,...args);
  };
  try {await assert.rejects(scanLocalSurface("vsix",after,{baselinePath:before,expectedTargetPath:after,expectedBaselinePath:before}),/VSIX canonical source changed/);}
  finally {fs.realpath=original;}
  assert.equal(swapped,true);
});
test("VSIX reader preserves explicit ancestor aliases, rejects leaf links and validates canonical constraints",async t=>{
  const f=await fixture(t),alias=path.join(f.base,"alias"),file=path.join(f.inside,"after.vsix");
  await fs.symlink(f.inside,alias,process.platform==="win32"?"junction":"dir");
  assert.deepEqual(await readVsixBytes(path.join(alias,"after.vsix")),await fs.readFile(file));
  assert.deepEqual(await readVsixBytes(path.relative(process.cwd(),file)),await fs.readFile(file));
  await fs.symlink(file,path.join(f.base,"leaf.vsix"));
  await assert.rejects(readVsixBytes(path.join(f.base,"leaf.vsix")),/not a link/);
  for(const expectedPath of [null,false,"relative.vsix"])await assert.rejects(readVsixBytes(file,{expectedPath}),/Invalid canonical VSIX/);
});
