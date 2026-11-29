#!/usr/bin/env node
"use strict";
// Historical signature math and recorded policy bindings, not renewed approval.
const fs=require("node:fs"),path=require("node:path"),crypto=require("node:crypto"),assert=require("node:assert/strict");
const {canonical}=require("./identity");
const base=path.resolve(process.argv[2]),hash=b=>crypto.createHash("sha256").update(b).digest("hex"),rows=[];
for(let repeat=1;repeat<=3;repeat++)for(const [suite,folder]of [["run","cases"],["regressions","regression-cases"]]){
 const report=JSON.parse(fs.readFileSync(path.join(base,`public-${suite}-${repeat}.json`)));
 for(const row of report.rows){
  const dir=path.join(base,`public-${folder}-${repeat}`,row.id),receipt=JSON.parse(fs.readFileSync(path.join(dir,"result.json")));
  const operator=path.join(dir,"operator"),trustFile=path.join(operator,"trust.json"),trust=fs.existsSync(trustFile)?JSON.parse(fs.readFileSync(trustFile)):null;
  const scan=JSON.parse(fs.readFileSync(path.join(operator,"scan-policy.json"))),policy=JSON.parse(fs.readFileSync(path.join(operator,"review-policy.json")));
  const selection=JSON.parse(fs.readFileSync(path.join(operator,"selection.json")));assert.equal(selection.controllerBuildId,report.controllerBuildId);assert.equal(selection.scannerBuildId,report.runtimeBuildId);
  for(const side of ["before","after"]){
   const raw=fs.readFileSync(path.join(dir,side+".json"));let envelope,result;
   if(!trust)result="trust-intentionally-missing";
   else{
    try{envelope=JSON.parse(raw);}catch{result="malformed-envelope";}
    if(envelope){
     const signer=trust.signers[envelope.signerId];assert.equal(signer.status,"active");assert.ok(signer.purposes.includes("dependency-review"));assert.ok(signer.publicKey.startsWith("-----BEGIN PUBLIC KEY-----"));
     const key=crypto.createPublicKey(signer.publicKey);assert.equal(key.asymmetricKeyType,"ed25519");
     const {signature,...payload}=envelope;
     result=crypto.verify(null,Buffer.from(canonical(payload)),key,Buffer.from(signature,"base64"))?"signature-verified":"signature-rejected";
     if(result==="signature-verified"){
      assert.equal(envelope.format,"pkgxray-change-snapshot-v1");assert.equal(envelope.purpose,"dependency-review");
      assert.equal(envelope.body.scanPolicySha256,hash(canonical(scan)));assert.equal(envelope.body.reviewPolicySha256,hash(canonical(policy)));
      if(receipt.snapshots[side]!==null){assert.equal(receipt.snapshots[side],hash(canonical(payload)));assert.ok(!trust.revokedSnapshots.includes(receipt.snapshots[side]));}
     }
    }
   }
   const expected=row.id==="PR-022"?"trust-intentionally-missing":row.id==="PR-006"&&side==="before"?"malformed-envelope":row.id==="PR-007"&&side==="after"?"signature-rejected":"signature-verified";
   assert.equal(result,expected,`${row.id}/${side}`);rows.push({repeat,id:row.id,side,result,passed:true,envelopeFileSha256:hash(raw)});
  }
 }
}
assert.equal(rows.length,138);
const result={schemaVersion:1,scope:"Retained historical signature math and recorded public policy hashes; not current freshness/revocation authorization or GitHub server proof",recheckedAt:new Date().toISOString(),expectedOutcomesMatched:138,total:138,signatureVerified:rows.filter(r=>r.result==="signature-verified").length,signatureRejected:rows.filter(r=>r.result==="signature-rejected").length,malformedEnvelope:rows.filter(r=>r.result==="malformed-envelope").length,trustIntentionallyMissing:rows.filter(r=>r.result==="trust-intentionally-missing").length,skipped:0,rows};
const output=process.argv.includes("--output")?path.resolve(process.argv[process.argv.indexOf("--output")+1]):path.join(base,"public-signature-recheck.json");
fs.writeFileSync(output,JSON.stringify(result,null,2)+"\n",{flag:"wx"});
console.log(JSON.stringify({...result,rows:undefined}));
