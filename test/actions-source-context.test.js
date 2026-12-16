"use strict";
const test=require("node:test"),assert=require("node:assert/strict"),fs=require("node:fs/promises"),os=require("node:os"),path=require("node:path");
const{scanGithubActions,DEFAULT_LIMITS,publicActionsContextCoverage}=require("../src/actions-scan");
const{scanLocalSurface,publicSurfaceResult}=require("../src/surface-scans");
const{authorizationFor}=require("../src/approval-policy");
const{gitProofFixture}=require("./helpers/git-proof-fixture");
const action='name: inert action\nruns:\n  using: composite\n  steps:\n    - uses: ./workspace-local-action\n    - shell: bash\n      run: node "$GITHUB_ACTION_PATH/scripts/entry.js"\n    - shell: bash\n      run: bash "$GITHUB_ACTION_PATH/scripts/helper.sh"\n';
const files={"action.yml":action,"scripts/entry.js":"// inert anchored entry\nmodule.exports = 1;\n","scripts/helper.sh":"#!/bin/sh\nprintf 'inert fixture only'\n","workspace-local-action/action.yml":"name: inert decoy\nruns:\n  using: node20\n  main: decoy.js\n","workspace-local-action/decoy.js":"// repository local decoy\nmodule.exports = 2;\n",".github/workflows/maintenance.yml":"jobs:\n  maintenance:\n    steps:\n      - uses: ./workspace-local-action\n"};
async function fixture(t,entries=files){const root=await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(),"pkgxray-action-context-")));t.after(()=>fs.rm(root,{recursive:true,force:true}));for(const[file,body]of Object.entries(entries)){const target=path.join(root,file);await fs.mkdir(path.dirname(target),{recursive:true});await fs.writeFile(target,body);}return root;}
async function forbidPaths(prefixes,callback){const methods=["lstat","stat","realpath","opendir","open","readFile"],saved=[];let attempts=0;for(const key of methods){const original=fs[key];saved.push([key,original]);fs[key]=async function(value,...args){const file=String(value);if(prefixes.some(prefix=>file===prefix||file.startsWith(prefix+path.sep))){attempts++;assert.fail("excluded context path was probed");}return original.call(this,value,...args);};}try{return await callback(()=>attempts);}finally{for(const[key,value]of saved)fs[key]=value;}}

test("workspace default retains maintenance/local uses traversal while action-repository selects only action sources",async t=>{
 const root=await fixture(t),plain=await scanGithubActions(root),explicit=await scanGithubActions(root,{sourceContext:"workspace"}),repository=await scanGithubActions(root,{sourceContext:"action-repository"});
 assert.deepEqual(explicit.report,plain.report);assert.deepEqual(explicit.sourceFiles,plain.sourceFiles);assert.deepEqual(explicit.sourceCoverage,plain.sourceCoverage);
 for(const file of Object.keys(files))assert.ok(Object.hasOwn(plain.sourceFiles,file),file);
 assert.deepEqual(Object.keys(repository.sourceFiles).sort(),["action.yml","scripts/entry.js","scripts/helper.sh"]);
 assert.equal(repository.sourceCoverage.sourceContext,"action-repository");assert.equal(plain.sourceCoverage.sourceContext,"workspace");assert.equal(repository.sourceCoverage.workspaceRelativeReferencesUnresolved,1);assert.equal(plain.sourceCoverage.workspaceRelativeReferencesUnresolved,0);
 assert.deepEqual(repository.sourceCoverage.runtimeFiles,["scripts/entry.js"]);assert.ok(repository.sourceCoverage.localReferences.some(edge=>edge.kind==="workspace-relative-action"&&edge.status==="unresolved"&&/^[a-f0-9]{64}$/.test(edge.referenceSha256)&&!Object.hasOwn(edge,"target")));
 assert.equal(repository.report.verdict,"review");assert.equal(repository.allowed,false);assert.ok(authorizationFor(repository.report,{sourceCoverage:repository.sourceCoverage}).mandatoryHoldReasons.length>0);
});
test("repository context never stats or reads maintenance workflows or caller-workspace decoys even through hostile links",async t=>{
 const root=await fixture(t,{"action.yml":action,"scripts/entry.js":files["scripts/entry.js"],"scripts/helper.sh":files["scripts/helper.sh"]}),outside=await fixture(t,{"action.yml":files["workspace-local-action/action.yml"],"decoy.js":"inert outside sentinel"});
 await fs.symlink(outside,path.join(root,".github"));await fs.symlink(outside,path.join(root,"workspace-local-action"));
 await forbidPaths([path.join(root,".github"),path.join(root,"workspace-local-action"),outside],async attempts=>{const result=await scanGithubActions(root,{sourceContext:"action-repository"});assert.equal(attempts(),0);assert.equal(result.sourceCoverage.workspaceRelativeReferencesUnresolved,1);assert.equal(result.sourceCoverage.scannedFiles,3);assert.ok(!JSON.stringify(result.sourceFiles).includes("outside sentinel"));});
});
test("repository Node main/pre/post remain action-relative without workflow authority",async t=>{
 const metadata='name: inert node\nruns:\n  using: node20\n  main: scripts/main.js\n  pre: scripts/pre.js\n  post: scripts/post.js\n';
 const entries={"action.yml":metadata,...Object.fromEntries(["main","pre","post"].map(name=>[`scripts/${name}.js`,"module.exports=1;\n"])),".github/workflows/maintenance.yml":files[".github/workflows/maintenance.yml"]};const root=await fixture(t,entries);
 await forbidPaths([path.join(root,".github")],async attempts=>{const result=await scanGithubActions(root,{sourceContext:"action-repository"});assert.equal(attempts(),0);assert.deepEqual(Object.keys(result.sourceFiles).sort(),["action.yml","scripts/main.js","scripts/post.js","scripts/pre.js"]);assert.equal(result.sourceCoverage.runtimeFiles.length,3);});
});
test("root metadata is required and unsafe/ambiguous roots do not fall back to maintenance source",async t=>{
 for(const entries of [{".github/workflows/maintenance.yml":files[".github/workflows/maintenance.yml"]},{"action.yml":action,"action.yaml":action,".github/workflows/maintenance.yml":files[".github/workflows/maintenance.yml"]}]){
  const root=await fixture(t,entries);await forbidPaths([path.join(root,".github")],async attempts=>{const result=await scanGithubActions(root,{sourceContext:"action-repository"});assert.equal(attempts(),0);assert.equal(Object.keys(result.sourceFiles).length,0);assert.ok(result.sourceCoverage.reasons.some(reason=>/Root action metadata/.test(reason)));assert.equal(result.report.verdict,"review");});
 }
});
test("source context validation rejects unsupported values and other-surface misuse before target I/O",async()=>{
 for(const sourceContext of [null,"repository","Workspace",true,{},[]]){
  await assert.rejects(scanGithubActions("/nonexistent-inert-project",{sourceContext}),/sourceContext/);await assert.rejects(scanLocalSurface("actions","/nonexistent-inert-project",{sourceContext}),/sourceContext/);
 }
 for(const surface of["skills","rust-go","vsix"])for(const sourceContext of["workspace","action-repository"])await assert.rejects(scanLocalSurface(surface,"/nonexistent-inert-project",{sourceContext}),/sourceContext/);
});
test("context shared budgets remain bounded and no raw unresolved reference enters new public counters",async t=>{
 const root=await fixture(t),limited=await scanGithubActions(root,{sourceContext:"action-repository",maxFiles:2,maxLocalReferences:4});assert.equal(limited.sourceCoverage.scannedFiles,2);assert.equal(limited.sourceCoverage.sourceLimits.maxFiles,2);assert.equal(limited.sourceCoverage.workspaceRelativeReferencesUnresolved,1);assert.ok(limited.sourceCoverage.localReferences.some(edge=>edge.status==="omitted"));
 const references=await scanGithubActions(root,{sourceContext:"action-repository",maxLocalReferences:1});assert.equal(references.sourceCoverage.localReferences.length,1);assert.equal(references.sourceCoverage.workspaceRelativeReferencesUnresolved,0);assert.ok(references.sourceCoverage.reasons.includes("local reference limit reached"));
 const marker="private-context-source-7194",poisoned={sourceContext:marker,workspaceRelativeReferencesUnresolved:201,sourceLimits:{maxFiles:marker,maxFileBytes:-1,maxTotalBytes:4,maxLocalReferences:1,maxDepth:2,private:marker}};
 const safe=publicActionsContextCoverage(poisoned);assert.equal(safe.sourceContext,null);assert.equal(safe.workspaceRelativeReferencesUnresolved,null);assert.equal(safe.sourceLimits.maxFiles,null);assert.ok(!JSON.stringify(safe).includes(marker));
 const publicResult=publicSurfaceResult({sourceFiles:{"source.js":marker},sourceCoverage:poisoned,report:{findings:[]}});assert.ok(!JSON.stringify(publicResult).includes(marker));assert.deepEqual(publicResult.sourceCoverage,safe);
 const cohort=require("../scripts/validate-surface-cohort").summarize({report:{verdict:"review",findings:[]},sourceCoverage:poisoned});assert.deepEqual(cohort.coverage.sourceLimits,safe.sourceLimits);assert.ok(!JSON.stringify(cohort).includes(marker));assert.deepEqual(publicActionsContextCoverage({sourceContext:"workspace",workspaceRelativeReferencesUnresolved:0,sourceLimits:DEFAULT_LIMITS}).sourceLimits,DEFAULT_LIMITS);
});
test("repository selection binds only captured action sources to Git proof and preserves original-only Jev policy",async t=>{
 const root=await fixture(t),proof=gitProofFixture(files),options={sourceContext:"action-repository",expectedGitRevision:proof.expectedRevision,gitObjectProof:proof.proof,jevOptions:{apiKey:"",request:()=>assert.fail("preview requested transport")}};
 const plain=await scanGithubActions(root,options),preview=await scanGithubActions(root,{...options,jevReview:"preview"});assert.equal(plain.sourceCoverage.gitObjectIntegrity.selectedPathCount,3);assert.equal(plain.sourceCoverage.gitObjectIntegrity.selectedPathsVerified,true);
 const workspace=await scanGithubActions(root,{...options,sourceContext:"workspace"});assert.equal(workspace.sourceCoverage.gitObjectIntegrity.selectedPathCount,6);
 assert.deepEqual(preview.report,plain.report);assert.deepEqual(preview.assessment.authorization,plain.assessment.authorization);assert.equal(preview.allowed,false);assert.equal(preview.jevReview.status,"preview");assert.ok(preview.jevReview.request.state.excerpts.some(excerpt=>excerpt.file==="action.yml"&&excerpt.text===action));assert.ok(!preview.jevReview.request.state.excerpts.some(excerpt=>excerpt.file.startsWith(".github/")||excerpt.file.startsWith("workspace-local-action/")));
 const safe=publicSurfaceResult(preview);assert.equal(safe.sourceCoverage.sourceContext,"action-repository");assert.equal(safe.sourceCoverage.workspaceRelativeReferencesUnresolved,1);assert.ok(!JSON.stringify(safe).includes("repository local decoy"));assert.equal(authorizationFor(preview.report,{sourceCoverage:preview.sourceCoverage}).behavioralCoverage,"partial");
});
