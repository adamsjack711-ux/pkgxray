"use strict";
// Trusted fixture controller. Runs with no network; never part of product authorization.
const fs = require("node:fs");
const crypto = require("node:crypto");
const { BUILD_ID } = require("/scanner/src/artifact");
const cfg = require("/scanner/src/config");
const now = new Date(Date.now()-10000).toISOString(), future = new Date(Date.now()+3600000).toISOString();
const s = JSON.parse(fs.readFileSync("/work/scenario.json"));
const data = JSON.parse(fs.readFileSync("/registry/packages.json"));
const config = cfg.loadConfig({ cwd: "/work/project" }).config;
function write(file, value) { fs.writeFileSync(file, JSON.stringify(value)); }
const policy = { schemaVersion:1, version:"fixture-policy-v1", issuedAt:now, validUntil:future, allowedRegistries:["https://registry.fixture"],
 scannerBuilds:[BUILD_ID], deniedNames:[], revokedArtifacts:[], approvalMaxAgeSeconds:1800, scannerConfig:config };
const pub = fs.readFileSync("/control/signer.pub","utf8");
const trust = { schemaVersion:1, issuedAt:now, validUntil:future, signers:{fixture:{status:"active",issuedAt:now,validUntil:future,publicKey:pub}},revokedBundles:[] };
const evidence = { schemaVersion:1,issuedAt:now,validUntil:future,packages:Object.fromEntries(Object.keys(data).map(n=>[`${n}@1.0.0`,{issuedAt:now,validUntil:future,vulnerabilities:[]}])) };
fs.mkdirSync("/work/operator",{recursive:true});
write("/work/operator/policy.json",policy);write("/work/operator/trust.json",trust);write("/work/operator/evidence.json",evidence);
write("/work/operator/runner.json",{schemaVersion:1,buildArgs:["/suite/build-fixture.js"]});
fs.copyFileSync("/control/signing.key","/work/operator/signing.key");fs.chmodSync("/work/operator/signing.key",0o600);
fs.mkdirSync("/work/project/node_modules",{recursive:true});fs.writeFileSync("/work/project/node_modules/PREVIOUS","previous install sentinel\n");
if(s.stage === "prepare") {
 const p=s.id;
 if(p.includes("denied"))policy.deniedNames=["fixture-leaf"];
 if(p.includes("missing-evidence"))delete evidence.packages["fixture-leaf@1.0.0"];
 if(p.includes("stale-evidence"))evidence.validUntil="2000-01-01T00:00:00Z";
 if(p.includes("unsupported-source") || p.includes("lock-v2")) {
  const lock=JSON.parse(fs.readFileSync("/work/project/package-lock.json"));
  if(p.includes("unsupported-source"))lock.packages["node_modules/fixture-leaf"].resolved="file:/tmp/not-supported.tgz";
  else lock.lockfileVersion=2;
  write("/work/project/package-lock.json",lock);
 }
 write("/work/operator/policy.json",policy);write("/work/operator/evidence.json",evidence);
}
