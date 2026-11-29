"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { run } = require("../.github/action/run");

test("Action applies both verdict policies and fails closed on scanner errors", t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "pkgxray-action-test-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const env = { GITHUB_WORKSPACE: root, RUNNER_TEMP: root, INPUT_PACKAGE: "ms@2.1.3", GITHUB_OUTPUT: path.join(root, "outputs") };
  for (const [code, verdict, policy, expected] of [[0,"safe","block",0],[2,"block","block",1],[3,"review","block",0],[3,"review","review",1]]) {
    assert.equal(run({ ...env, "INPUT_FAIL-ON": policy }, (node, args, options) => {
      assert.equal(options.shell, false);
      assert.equal(args[2], "npm:ms@2.1.3");
      fs.writeSync(options.stdio[1], JSON.stringify({ report: { verdict } }));
      return { status: code };
    }), expected);
  }
  for (const response of [{ status: 1 }, { status: null, error: new Error("timeout") }, { status: 0 }]) {
    assert.throws(() => run(env, (node, args, options) => {
      fs.writeSync(options.stdio[1], '{"report":{"verdict":"block"}}'); return response;
    }));
  }
  assert.throws(() => run({ ...env, INPUT_PACKAGE: "ms@latest" }));
  assert.throws(() => run({ ...env, INPUT_PACKAGE: "ms@2.1.3; echo injected" }));
});

test("Action rejects manifest symlinks outside the workspace", { skip: process.platform === "win32" }, t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "pkgxray-action-path-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  fs.mkdirSync(path.join(root, "workspace"));
  fs.writeFileSync(path.join(root, "outside.json"), "{}");
  fs.symlinkSync(path.join(root, "outside.json"), path.join(root, "workspace", "package.json"));
  assert.throws(() => run({ GITHUB_WORKSPACE: path.join(root, "workspace") }), /within GITHUB_WORKSPACE/);
});

test("Action audits an auto-detected manifest with the real bundled CLI", t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "pkgxray-action-empty-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  fs.writeFileSync(path.join(root, "package-lock.json"), JSON.stringify({ name: "empty", lockfileVersion: 3, packages: {} }));
  assert.equal(run({ GITHUB_WORKSPACE: root, RUNNER_TEMP: root }), 0);
});

test("Action owns its threshold when a project disables CLI failures", t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "pkgxray-action-policy-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  fs.writeFileSync(path.join(root, "package.json"), JSON.stringify({ name: "unresolved", dependencies: { example: "workspace:*" } }));
  fs.writeFileSync(path.join(root, ".pkgxray.json"), JSON.stringify({ failOn: "never" }));
  const env = { ...process.env, GITHUB_WORKSPACE: root, RUNNER_TEMP: root, PKGXRAY_FAIL_ON: "never" };
  assert.equal(run({ ...env, "INPUT_FAIL-ON": "block" }), 0);
  assert.equal(run({ ...env, "INPUT_FAIL-ON": "review" }), 1);
});

test("Action change-review mode owns its policy result and cannot clear missing evidence", t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "pkgxray-action-changes-"));
  t.after(() => fs.rmSync(root, {recursive:true,force:true}));
  for (const name of ["before","after","policy"]) fs.writeFileSync(path.join(root,name+".json"),"{}");
  const env = {GITHUB_WORKSPACE:root,RUNNER_TEMP:root,"INPUT_CHANGES-BEFORE":"before.json","INPUT_CHANGES-AFTER":"after.json","INPUT_CHANGES-POLICY":"policy.json"};
  for(const [verdict,status,exitCode,failOn,expected] of [["safe","compared",0,"block",0],["review","compared",3,"block",0],["review","compared",3,"review",1],["review","partial",3,"block",1],["review","unavailable",3,"block",1],["block","compared",2,"block",1]]) {
    assert.equal(run({...env,"INPUT_FAIL-ON":failOn},(_node,args,options)=>{
      assert.equal(args[1],"changes");assert.equal(options.shell,false);
      fs.writeSync(options.stdio[1],JSON.stringify({verdict,status,advisoryOnly:true,installationApproved:false}));return {status:exitCode};
    }),expected);
  }
  assert.throws(()=>run({...env,INPUT_PACKAGE:"ms@2.1.3"}));
  assert.throws(()=>run({...env,"INPUT_CHANGES-POLICY":""}));
  assert.throws(()=>run(env,(_node,_args,options)=>{fs.writeSync(options.stdio[1],JSON.stringify({verdict:"safe",status:"compared",installationApproved:true}));return {status:0};}));
});

test("Action executes real offline change-review CLI and holds missing evidence despite workspace failOn never",t=>{
  const root=fs.mkdtempSync(path.join(os.tmpdir(),"pkgxray-action-change-real-"));t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
  const fixtures=require('../benchmark/update-review-v1/fixtures').fixtures();
  fs.writeFileSync(path.join(root,'.pkgxray.json'),JSON.stringify({failOn:'never'}));
  const env={...process.env,GITHUB_WORKSPACE:root,RUNNER_TEMP:root,PKGXRAY_FAIL_ON:'never',"INPUT_CHANGES-BEFORE":"before.json","INPUT_CHANGES-AFTER":"after.json","INPUT_CHANGES-POLICY":"policy.json"};
  for(const [id,expected]of [['no-change',0],['missing-candidate-evidence',1],['credential-finding-added',1]]){
    const item=fixtures.find(item=>item.id===id);for(const key of ['before','after','policy'])fs.writeFileSync(path.join(root,key+'.json'),JSON.stringify(item[key]));
    assert.equal(run(env),expected,id);
  }
});
