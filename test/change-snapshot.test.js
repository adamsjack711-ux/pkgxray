"use strict";
const test = require("node:test"), assert = require("node:assert/strict");
const { parseJson, hash, snapshotIdentity, makeEnvelope } = require("../src/change-snapshot");
const { compareUpgradeFindings } = require("../src/upgrade-diff");
const crypto = require("node:crypto");
test("protected JSON rejects duplicate and escaped duplicate keys at every depth", () => {
  for (const text of ['{"a":1,"a":2}', '{"a":1,"\\u0061":2}', '{"nested":[{"a":1,"a":2}]}']) {
    assert.throws(() => parseJson(Buffer.from(text)), /UPDATE_SNAPSHOT_INPUT_INVALID/);
  }
  assert.deepEqual(parseJson(Buffer.from('{"a":[1,true,null,{"b":"escaped\\ntext"}],"c":{}}')), { a: [1,true,null,{b:"escaped\ntext"}], c:{} });
  assert.throws(() => parseJson(Buffer.from([0xff])));
});
test("revocation identity survives whitespace and signature encoding changes, and binds purpose", () => {
  const key = crypto.generateKeyPairSync("ed25519").privateKey;
  const envelope = makeEnvelope({schemaVersion:1}, "local", key);
  assert.equal(snapshotIdentity(envelope), snapshotIdentity(JSON.parse(JSON.stringify(envelope, null, 4))));
  assert.equal(snapshotIdentity(envelope), snapshotIdentity({...envelope, signature:"different encoding"}));
  assert.notEqual(snapshotIdentity(envelope), snapshotIdentity({...envelope,purpose:"install"}));
});
function observation(snippet, line = 1) {
  const file = "index.js", category = "credential-export", severity = "high";
  return { assessment:{engine:{buildId:"unit-scanner"},policySha256:"unit-policy",checks:{source:"completed",vulnerabilities:"completed"},authorization:{behavioralCoverage:"completed",mandatoryHoldReasons:[]}},
    report:{projectionVersion:1,findings:[{category,severity,identitySha256:hash(JSON.stringify([category,severity,file,snippet])),fileSha256:hash(file),line}]} };
}
test("projected finding identity preserves line moves and detects changed evidence without serializing source", () => {
  const a = observation("PRIVATE_SOURCE_MARKER_88420"), moved = observation("PRIVATE_SOURCE_MARKER_88420", 200), changed = observation("different evidence");
  assert.doesNotMatch(JSON.stringify(a), /PRIVATE_SOURCE_MARKER/);
  assert.equal(compareUpgradeFindings(a,moved).added.length,0);
  assert.equal(compareUpgradeFindings(a,changed).added.length,1);
  assert.equal(compareUpgradeFindings(a,changed).notObserved.length,1);
  assert.equal(compareUpgradeFindings(a,changed).status,"compared");
});
test("projected observations with missing identities or incomplete scans cannot imply disappearance", () => {
  const a = observation("old"), b = observation("new");
  b.assessment.checks.source="skipped";
  assert.equal(compareUpgradeFindings(a,b).status,"partial");
  assert.equal(compareUpgradeFindings(a,b).notObserved,null);
  delete b.report.findings[0].identitySha256;
  assert.equal(compareUpgradeFindings(a,b).status,"unavailable");
});
