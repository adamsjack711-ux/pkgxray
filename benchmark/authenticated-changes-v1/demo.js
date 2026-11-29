#!/usr/bin/env node
"use strict";
// Disposable inert fixture only. No user credentials or network acquisition.
const fs=require("node:fs"),os=require("node:os"),path=require("node:path"),assert=require("node:assert/strict");
const {fixture,write,treeDigest}=require("./fixtures"),{produce,invoke}=require("./run");
const root=path.resolve(__dirname,"../.."),directory=fs.mkdtempSync(path.join(os.tmpdir(),"pkgxray-auth-demo-"));
try {
  const f=fixture(directory,root,"transitive"),network=path.join(directory,"NETWORK_ATTEMPT"),initial=treeDigest(f.project);
  const first=produce(root,f,network);assert.equal(first.exit,0);
  const after=path.join(directory,"after.json"),second=produce(root,f,network,{output:after});assert.equal(second.exit,0);
  const args=["changes","--before",f.output,"--after",after,"--before-project",f.project,"--after-project",f.project,"--scan-policy",f.scanPolicy,"--trust",f.trust,"--policy",f.policy,"--format","json"];
  const compared=invoke(root,args,network);assert.equal(compared.exit,0);assert.equal(compared.data.evidenceAuthenticated,true);assert.equal(compared.data.installationApproved,false);
  const trust=JSON.parse(fs.readFileSync(f.trust));trust.revokedSnapshots=[first.data.snapshotSha256];write(f.trust,trust);
  const revoked=invoke(root,args,network);assert.equal(revoked.exit,3);assert.equal(revoked.reason,"UPDATE_SNAPSHOT_REVOKED");
  assert.equal(treeDigest(f.project),initial);assert.equal(fs.existsSync(network),false);assert.equal(fs.existsSync(path.join(directory,"LIFECYCLE_RAN")),false);
  console.log(JSON.stringify({schemaVersion:1,scope:"Disposable local direct/transitive observation demo",created:2,snapshotBytes:[fs.statSync(f.output).size,fs.statSync(after).size],comparison:compared.reason,evidenceAuthenticated:true,revokedProducerId:revoked.reason,installationApproved:false,projectUnchanged:true,networkAttemptsObserved:0,lifecycleScriptsRan:false,fixtureCleanup:true},null,2));
} finally {fs.rmSync(directory,{recursive:true,force:true});}
