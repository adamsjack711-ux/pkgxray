"use strict";
const fs=require("node:fs"),crypto=require("node:crypto");
const {signed}=require("/scanner/src/bundle");
const s=JSON.parse(fs.readFileSync("/work/scenario.json"));
const file="/work/bundle/manifest.json";
const e=JSON.parse(fs.readFileSync(file)),b=e.body;
const p=JSON.parse(fs.readFileSync("/work/operator/policy.json")),t=JSON.parse(fs.readFileSync("/work/operator/trust.json"));
const id=s.id;let resign=false,key=fs.readFileSync("/work/operator/signing.key"),signer=e.signerId;
const d=b.dependencies.find(p=>p.name==="fixture-leaf")||b.dependencies.at(-1),archive=`/work/bundle/archives/${d.archiveSha256}.tgz`;
function write(f,v){fs.writeFileSync(f,JSON.stringify(v));}
if(id==="verify-lock-change")fs.appendFileSync("/work/project/package-lock.json","\n");
if(id==="verify-manifest-input-change")fs.appendFileSync("/work/project/package.json","\n");
if(id==="verify-policy-change")p.version="changed";
if(id==="verify-archive-missing")fs.unlinkSync(archive);
if(id==="verify-archive-altered" || id==="install-failure-preserves-previous")fs.appendFileSync(archive,"altered");
if(id==="verify-receipt-missing"){delete d.approval;resign=true;}
if(id==="verify-receipt-expired"){d.approval.issuedAt="2000-01-01T00:00:00Z";resign=true;}
if(id==="verify-receipt-revoked" || id==="build-denied-input")p.revokedArtifacts=[d.archiveSha256];
if(id==="verify-manifest-altered")b.evidenceSha256="altered";
if(id==="verify-signature-altered")e.signature=Buffer.alloc(64).toString("base64");
if(id==="verify-signer-unknown"){signer="unknown";resign=true;}
if(id==="verify-signer-revoked")t.signers.fixture.status="revoked";
if(id==="verify-trust-stale")t.validUntil="2000-01-01T00:00:00Z";
if(id==="verify-policy-stale")p.validUntil="2000-01-01T00:00:00Z";
if(id==="verify-incomplete-bundle"){b.dependencies=b.dependencies.filter(p=>p.location!==d.location);resign=true;}
if(id==="verify-bundle-expired"){b.validUntil="2000-01-01T00:00:00Z";resign=true;}
if(id==="verify-scanner-untrusted")p.scannerBuilds=[];
if(id==="verify-approval-policy-binding"){d.approval.policySha256="altered";resign=true;}
if(id==="verify-receipt-unsupported"){d.approval.schemaVersion=1;resign=true;}
if(id==="verify-archive-symlink"){fs.copyFileSync(archive,archive+".real");fs.unlinkSync(archive);fs.symlinkSync(archive+".real",archive);}
if(id==="verify-rotated-signer"){
 const k=crypto.generateKeyPairSync("ed25519");key=k.privateKey;signer="rotated";
 t.signers.rotated={...t.signers.fixture,publicKey:k.publicKey.export({type:"spki",format:"pem"})};t.signers.fixture.status="revoked";resign=true;
}
if(id==="verify-bundle-revoked"||id==="verify-bundle-revoked-reformatted") {
 const {signature,...payload}=e;
 t.revokedBundles=[require("/scanner/src/artifact").fingerprint(payload)];
}
write(file,resign?signed(b,signer,key):e);
if(id==="verify-bundle-revoked-reformatted")fs.writeFileSync(file,"\n  "+JSON.stringify(e,null,4)+"\n");
write("/work/operator/policy.json",p);write("/work/operator/trust.json",t);
if(id==="verify-trust-missing")fs.unlinkSync("/work/operator/trust.json");
if(id==="verify-policy-missing")fs.unlinkSync("/work/operator/policy.json");
if(id==="install-bundle-missing" || id==="build-bundle-missing")fs.rmSync("/work/bundle",{recursive:true});
fs.rmSync("/work/operator/signing.key"); // Offline builder never receives private signing capability.
