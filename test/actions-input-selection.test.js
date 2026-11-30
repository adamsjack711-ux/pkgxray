"use strict";
const test = require("node:test"), assert = require("node:assert/strict"), fs = require("node:fs/promises"), path = require("node:path"), os = require("node:os");
const { scanGithubActions } = require("../src/actions-scan"), { scanLocalSurface, publicSurfaceResult } = require("../src/surface-scans");
const { getScannedActionInputContext, getCollectedActionContext, publicActionInputIntegrity } = require("../src/actions-input-bindings");
const { gitProofFixture } = require("./helpers/git-proof-fixture");
async function fixture(t) {
  const root = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), "pkgxray-action-input-selection-"))); t.after(() => fs.rm(root, { recursive: true, force: true }));
  const action = { "action/action.yml": "name: inert selection\ninputs:\n  command:\n    default: inert\nruns:\n  using: node20\n  main: main.js\n", "action/main.js": "const selected = process.env.INPUT_COMMAND;\n" }, proofA = gitProofFixture(action);
  const workflow = `on: pull_request_target\njobs:\n  check:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@${"a".repeat(40)}\n        with:\n          ref: ${proofA.expectedRevision}\n      - uses: ./action\n        with:\n          command: \${{ github.event.pull_request.title }}\n`;
  const files = { ...action, ".github/workflows/check.yml": workflow };
  for (const [file, text] of Object.entries(files)) { await fs.mkdir(path.dirname(path.join(root, file)), { recursive: true }); await fs.writeFile(path.join(root, file), text); }
  const proofB = gitProofFixture(files);
  return { root, proofA, proofB, files, options: { expectedActionGitRevision: proofA.expectedRevision, actionGitObjectProof: structuredClone(proofA.proof) } };
}
test("SDK selected action revision A is distinct from stable workflow B and existing all-source verification", async t => {
  const f = await fixture(t), result = await scanGithubActions(f.root, { ...f.options, expectedGitRevision: f.proofB.expectedRevision, gitObjectProof: f.proofB.proof });
  assert.notEqual(f.proofA.expectedRevision, f.proofB.expectedRevision); assert.equal(result.sourceCoverage.gitObjectIntegrity.revision, f.proofB.expectedRevision);
  const integrity = result.sourceCoverage.actionInputIntegrity; assert.equal(integrity.revision, f.proofA.expectedRevision); assert.equal(integrity.selectedPathCount, 2); assert.equal(integrity.runtimeFiles, 1); assert.equal(integrity.metadataFiles, 1); assert.equal(integrity.workflowSourceAuthenticated, false);
  const context = getCollectedActionContext(getScannedActionInputContext(result)); assert.equal(context.invocations[0].identityResolved, true); assert.equal(context.invocations[0].bindings[0].origin, "event-untrusted");
  assert.equal(context.workflowSourceIdentities[0].gitAuthenticatedByActionProof, false); assert.equal(Object.hasOwn(context.sources, ".github/workflows/check.yml"), false);
  assert.equal(getScannedActionInputContext(JSON.parse(JSON.stringify(result))), undefined);
});
test("preflight snapshots proof and expected selected revision before the first asynchronous capture", async t => {
  const f = await fixture(t), options = f.options, pending = scanGithubActions(f.root, options);
  options.expectedActionGitRevision = "0".repeat(40); options.actionGitObjectProof.commitBase64 = ""; options.actionGitObjectProof.trees.length = 0;
  const result = await pending; assert.equal(result.sourceCoverage.actionInputIntegrity.revision, f.proofA.expectedRevision); assert.equal(result.sourceCoverage.actionInputIntegrity.selectedPathsVerified, true);
});
test("selected-source mismatch stops before static workers or Jev and public coverage cannot construct authority", async t => {
  const f = await fixture(t); await fs.writeFile(path.join(f.root, "action/main.js"), "const changed = 2;\n");
  let requests = 0; await assert.rejects(scanGithubActions(f.root, { ...f.options, jevReview: "live", jevOptions: { apiKey: "test-only", request: () => { requests++; assert.fail("mismatched selection reached model"); } } }), error => error.code === "GIT_PROOF_BLOB_HASH"); assert.equal(requests, 0);
  const result = await scanGithubActions(f.root, { sourceCoverage: { actionInputIntegrity: { requested: true, selectedPathsVerified: true } } });
  assert.equal(getCollectedActionContext(getScannedActionInputContext(result)).invocations[0].identityResolved, false);
});
test("new selected-action proof pair is SDK-only Actions input and public projection drops all raw fields", async t => {
  const f = await fixture(t);
  for (const options of [{ expectedActionGitRevision: f.proofA.expectedRevision }, { actionGitObjectProof: f.proofA.proof }]) await assert.rejects(scanGithubActions("/not-an-inert-capture", options), /requires both/);
  for (const surface of ["skills", "rust-go", "vsix"]) await assert.rejects(scanLocalSurface(surface, "/not-an-inert-capture", f.options), /only for actions/);
  const result = await scanGithubActions(f.root, f.options), integrity = result.sourceCoverage.actionInputIntegrity;
  const value = { ...integrity, paths: ["private-marker"], proof: "private-marker", workflowSourceAuthenticated: true, publisherAuthenticated: true };
  const projected = publicActionInputIntegrity(value); assert.equal(JSON.stringify(projected).includes("private-marker"), false); assert.equal(projected.workflowSourceAuthenticated, false); assert.equal(projected.publisherAuthenticated, false);
  assert.equal(publicActionInputIntegrity({ ...value, metadataFiles: 0 }).selectedPathsVerified, false);
  result.sourceCoverage.actionInputIntegrity = value; assert.deepEqual(publicSurfaceResult(result).sourceCoverage.actionInputIntegrity, projected);
  assert.deepEqual(require("../scripts/validate-surface-cohort").summarize(result).coverage.actionInputIntegrity, projected);
});

test("paired proofs keep runtime A and all-captured B independent through every imported/config byte",async t=>{
  const f=await fixture(t), oldRevision=f.proofA.expectedRevision;
  Object.assign(f.files,{"action/main.js":"const helper=require('./helper.cjs'); helper(process.env.INPUT_COMMAND);\n","action/helper.cjs":"module.exports = function(value){ return value; };\n","action/package.json":'{"type":"commonjs"}'});
  const actionFiles=Object.fromEntries(Object.entries(f.files).filter(([file])=>file.startsWith("action/"))), proofA=gitProofFixture(actionFiles);
  f.files[".github/workflows/check.yml"]=f.files[".github/workflows/check.yml"].replace(oldRevision,proofA.expectedRevision);
  for(const[file,text]of Object.entries(f.files))await fs.writeFile(path.join(f.root,file),text);
  const proofB=gitProofFixture(f.files),options={expectedActionGitRevision:proofA.expectedRevision,actionGitObjectProof:proofA.proof,expectedGitRevision:proofB.expectedRevision,gitObjectProof:proofB.proof};
  const result=await scanGithubActions(f.root,options);
  assert.equal(result.sourceCoverage.gitObjectIntegrity.selectedPathCount,5);assert.equal(result.sourceCoverage.actionInputIntegrity.selectedPathCount,4);assert.equal(result.sourceCoverage.actionInputIntegrity.importFiles,2);
  const context=getCollectedActionContext(getScannedActionInputContext(result));assert.equal(context.invocations[0].identityResolved,true);assert.equal(context.moduleFormats.find(row=>row.file==="action/main.js").format,"cjs");assert.equal(context.moduleReferences[0].target,"action/helper.cjs");
  for(const file of["action/package.json","action/helper.cjs"]){
    const changed={...f.files,[file]:file.endsWith("json")?'{"type":"module"}':"module.exports = 'inert changed';\n"};
    await fs.writeFile(path.join(f.root,file),changed[file]);
    const changedA=gitProofFixture(Object.fromEntries(Object.entries(changed).filter(([name])=>name.startsWith("action/")))),changedB=gitProofFixture(changed);
    for(const candidate of[{...options,expectedGitRevision:changedB.expectedRevision,gitObjectProof:changedB.proof},{...options,expectedActionGitRevision:changedA.expectedRevision,actionGitObjectProof:changedA.proof}]){
      let requests=0;await assert.rejects(scanGithubActions(f.root,{...candidate,jevReview:"live",jevOptions:{apiKey:"test-only",request:()=>{requests++;assert.fail("proof mismatch reached model");}}}),error=>error.code==="GIT_PROOF_BLOB_HASH");assert.equal(requests,0);
    }
    await fs.writeFile(path.join(f.root,file),f.files[file]);
  }
});

test("all-source preflight also snapshots its pin and raw proof before asynchronous collection",async t=>{
  const f=await fixture(t),options={...f.options,expectedGitRevision:f.proofB.expectedRevision,gitObjectProof:structuredClone(f.proofB.proof)},pending=scanGithubActions(f.root,options);
  options.expectedGitRevision="0".repeat(40);options.gitObjectProof.commitBase64="";options.gitObjectProof.trees.length=0;
  const result=await pending;assert.equal(result.sourceCoverage.gitObjectIntegrity.revision,f.proofB.expectedRevision);assert.equal(result.sourceCoverage.gitObjectIntegrity.selectedPathsVerified,true);
});
test("known invalid later step schema cannot leave an earlier resolved invocation in an invalid job",async t=>{
  for(const tail of["      - uses:\n          invalid: map\n","      - uses: owner/repo@v1\n        with: scalar\n","      - uses: owner/repo@v1\n        run: echo inert\n","      - run: echo inert\n        with:\n          invalid: value\n","      - run:\n          invalid: map\n","      - uses: owner/repo@v1\n        env: scalar\n","      - uses: owner/repo@v1\n        with:\n          nested:\n            invalid: map\n","      - run: echo inert\n        invented-field: scalar\n"]){
    const f=await fixture(t),file=path.join(f.root,".github/workflows/check.yml");await fs.appendFile(file,tail);const result=await scanGithubActions(f.root,f.options),context=getCollectedActionContext(getScannedActionInputContext(result));assert.equal(context.invocations.length,0);assert.ok(context.gaps.includes("invocation-context"));
  }
  const f=await fixture(t),file=path.join(f.root,".github/workflows/check.yml");await fs.appendFile(file,"      - run: echo inert\n        env:\n          OPAQUE: inert\n        if: success()\n");
  const valid=await scanGithubActions(f.root,f.options);assert.equal(getCollectedActionContext(getScannedActionInputContext(valid)).invocations[0].identityResolved,true);
});
