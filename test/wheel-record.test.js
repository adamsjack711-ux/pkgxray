"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs/promises");
const os = require("node:os");
const path = require("node:path");
const { extractWheel } = require("../src/wheel");
const { parseWheelRecord, RECORD_MAX_BYTES } = require("../src/wheel-record");
const { zip, wheel } = require("./helpers/wheel-fixture");
const recordPath = "demo-1.0.dist-info/RECORD";
const hash = (data, algorithm = "sha256") => `${algorithm}=${crypto.createHash(algorithm).update(data).digest("base64url")}`;
async function extract(t, bytes) {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "pkgxray-record-"));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  const archive = path.join(root, "fixture.whl"); await fs.writeFile(archive, bytes);
  return extractWheel(archive, path.join(root, "unpacked"), {verifyRecord:true});
}
function recordZip(record, extra = [{name:"demo.py",content:"VALUE = 1\n"}]) {
  return zip([...extra, {name:recordPath,content:record}]);
}
const inert = "VALUE = 1\n";
test("wheel RECORD verifies sha256/384/512 and explicit self entry", async t => {
  for (const algorithm of ["sha256", "sha384", "sha512"]) {
    const result = await extract(t, recordZip(`demo.py,${hash(inert,algorithm)},${Buffer.byteLength(inert)}\r\n${recordPath},,\r\n`));
    assert.equal(result.recordIntegrity.status,"verified");
    assert.equal(result.recordIntegrity.filesVerified,1);
    assert.deepEqual(result.recordIntegrity.algorithms,[algorithm]);
    assert.equal(result.recordIntegrity.publisherAuthenticated,false);
  }
});
test("valid fixture wheel and quoted CSV names retain matching byte hashes", async t => {
  const result = await extract(t,wheel([{name:"demo/a,b.py",content:inert}]));
  assert.equal(result.recordIntegrity.filesVerified,3);
  const quoted = await extract(t,recordZip(`"demo/a,b.py",${hash(inert)},${inert.length}\n${recordPath},,\n`,[{name:"demo/a,b.py",content:inert}]));
  assert.equal(quoted.recordIntegrity.filesVerified,1);
  // Exercise an escaped quote in the pure parser, independent of OS filename rules.
  const parsed = parseWheelRecord(Buffer.from(`"a""b.py",${hash(inert)},${inert.length}\n${recordPath},,\n`),[
    {name:'a"b.py',length:inert.length},{name:recordPath,length:1}
  ],recordPath);
  assert.equal(parsed.records.has('a"b.py'),true);
});
test("RECORD rejects missing members, extra paths, duplicate rows and unsupported hashes", async t => {
  const good = `demo.py,${hash(inert)},${inert.length}\n`;
  const cases = [
    "", `${recordPath},,\n`, good, good+good+`${recordPath},,\n`,
    good+`../outside.py,${hash(inert)},${inert.length}\n${recordPath},,\n`,
    `demo.py,,${inert.length}\n${recordPath},,\n`,
    `demo.py,${hash(inert,"sha1")},${inert.length}\n${recordPath},,\n`,
    `demo.py,sha256=bogus,${inert.length}\n${recordPath},,\n`,
    `demo.py,${hash(inert)}=,${inert.length}\n${recordPath},,\n`,
    `demo.py,${hash(inert)},0\n${recordPath},,\n`,
    good+`${recordPath},${hash("")},0\n`,
    `"demo.py,${hash(inert)},${inert.length}\n${recordPath},,\n`,
    `demo.py,${hash(inert)},${inert.length},extra\n${recordPath},,\n`
  ];
  for (const record of cases) await assert.rejects(extract(t,recordZip(record)),/Wheel RECORD rejected/);
});
test("valid ZIP CRC cannot hide mismatched wheel RECORD bytes", async t => {
  const bytes = recordZip(`demo.py,${hash("different bytes")},${inert.length}\n${recordPath},,\n`);
  await assert.rejects(extract(t,bytes),/member hash mismatch/);
});
test("deprecated signature members are explicitly unverified and cannot be listed in RECORD", async t => {
  const record = `demo.py,${hash(inert)},${inert.length}\n${recordPath},,\n`;
  const extra = [{name:"demo.py",content:inert},{name:recordPath+".jws",content:"inert unverified signature"}];
  const result = await extract(t,recordZip(record,extra));
  assert.deepEqual(result.recordIntegrity.signatureFiles,[recordPath+".jws"]);
  assert.equal(result.recordIntegrity.signatureVerification,"not-performed");
  await assert.rejects(extract(t,recordZip(record+`${recordPath}.jws,,\n`,extra)),/signature member/);
});
test("RECORD needs exactly one top-level file and has independent resource/encoding bounds", async t => {
  await assert.rejects(extract(t,zip([{name:"demo.py",content:inert}])),/RECORD is required/);
  await assert.rejects(extract(t,zip([{name:recordPath,content:""},{name:"other-1.0.dist-info/RECORD",content:""}])),/RECORD is required/);
  await assert.rejects(extract(t,recordZip("x".repeat(RECORD_MAX_BYTES+1))),/record byte limit/);
  const entries = [{name:recordPath,length:1}];
  for (const text of ["\ufeff"+recordPath+",,\n", '"bad\nname",,\n', "x".repeat(4097)]) {
    assert.throws(()=>parseWheelRecord(Buffer.from(text),entries,recordPath),/Wheel RECORD rejected/);
  }
});
