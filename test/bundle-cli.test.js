"use strict";
const test=require("node:test"),assert=require("node:assert/strict");
const fs=require("node:fs/promises"),os=require("node:os"),path=require("node:path");
const {spawnSync}=require("node:child_process");
const main=path.resolve(__dirname,"../bin/audit.js"),legacy=path.resolve(__dirname,"../bin/bundle.js");
const run=(file,args,cwd)=>spawnSync(process.execPath,[file,...args],{encoding:"utf8",cwd});
test("root and nested bundle help expose the signed workflow without touching project files",async t=>{
 const dir=await fs.mkdtemp(path.join(os.tmpdir(),"bundle-cli-help-"));t.after(()=>fs.rm(dir,{recursive:true,force:true}));
 for(const [file,args]of [[main,["--help"]],[main,["bundle"]],[main,["bundle","--help"]],[main,["bundle","prepare","--help"]],[legacy,["--help"]]]){
  const r=run(file,args,dir);assert.equal(r.status,0,r.stderr);assert.match(r.stderr,/bundle/);assert.match(r.stderr,/prepare/);assert.match(r.stderr,/build/);
 }
 assert.deepEqual(await fs.readdir(dir),[]);
});
test("both entrypoints refuse malformed options and install-time Jev before side effects",async t=>{
 const dir=await fs.mkdtemp(path.join(os.tmpdir(),"bundle-cli-invalid-"));t.after(()=>fs.rm(dir,{recursive:true,force:true}));
 for(const tail of [["install","--jev-review","yes"],["install","--bundle"],["prepare","--unknown","sensitive-value-must-not-echo"],["install","--audit","a","--audit","b"],["unknown"]])for(const [file,prefix]of [[main,["bundle"]],[legacy,[]]]){
  const r=run(file,[...prefix,...tail],dir);assert.equal(r.status,3,r.stderr);assert.ok(!r.stderr.includes("sensitive-value-must-not-echo"));
 }
 assert.deepEqual(await fs.readdir(dir),[]);
});
test("main and standalone entrypoints default to cwd and share an audited fail-closed refusal",async t=>{
 const dir=await fs.mkdtemp(path.join(os.tmpdir(),"bundle-cli-default-"));t.after(()=>fs.rm(dir,{recursive:true,force:true}));
 for(const [file,prefix]of [[main,["bundle"]],[legacy,[]]]){
  const r=run(file,[...prefix,"verify","--bundle",path.join(dir,"missing"),"--policy",path.join(dir,"missing-policy"),"--trust",path.join(dir,"missing-trust"),"--audit",path.join(dir,"audit.jsonl")],dir);
  assert.equal(r.status,3,r.stderr);assert.equal(JSON.parse(r.stdout).reason,"BUNDLE_MISSING");
 }
 assert.ok(!(await fs.readdir(dir)).includes("node_modules"));
 const log=(await fs.readFile(path.join(dir,"audit.jsonl"),"utf8")).trim().split("\n").map(JSON.parse);assert.equal(log.length,2);assert.ok(log.every(r=>r.reason==="BUNDLE_MISSING"));
});
