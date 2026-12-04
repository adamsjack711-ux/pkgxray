"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs/promises");
const { CONTROLS, checksumPin, projection, runValidation, parseArgs } = require("../scripts/validate-go-public");
const digest = "h1:" + Buffer.alloc(32, 17).toString("base64");
const metadata = pin => `123\n${pin.name} ${pin.version} ${digest}\n${pin.name} ${pin.version}/go.mod ${digest}\n\nUNVERIFIED-SIGNATURE-DATA\n`;
test("Go validation plans without network and accepts only unique exact canonical checksum records", async () => {
  const report = await runValidation({}, { lookup: () => assert.fail("network"), scan: () => assert.fail("scan") });
  assert.equal(report.rows.length, 3); assert.equal(report.summary.attempted, 0); assert.equal(report.summary.metrics, null);
  const pin = CONTROLS[0], record = checksumPin(pin, metadata(pin));
  assert.equal(record.archiveH1, digest); assert.equal(record.goModH1, digest);
  assert.equal(record.checksumDatabaseSignatureVerified, false);
  assert.throws(() => checksumPin(pin, metadata(CONTROLS[1])));
  assert.throws(() => checksumPin(pin, metadata(pin) + `${pin.name} ${pin.version} ${digest}\n`));
  assert.throws(() => parseArgs(["--output"])); assert.throws(() => parseArgs(["--jev-review"]));
});
test("Go controls pin every selection first, retain errors and redact source, paths and metadata", async () => {
  let lookups = 0, calls = 0; const paths = [];
  const report = await runValidation({ runNetwork: true }, {
    lookup: async pin => { lookups++; if (pin === CONTROLS[1]) throw new Error("PRIVATE-MARKER"); return metadata(pin); },
    scan: async (target, options) => {
      calls++; paths.push(target); assert.equal(lookups, 3);
      assert.equal(options.verifyArtifacts, true); assert.equal(options.vulnerabilityCheck, false); assert.equal(options.jevReview, undefined);
      const lines = (await fs.readFile(target, "utf8")).trim().split("\n"); assert.equal(lines.length, 2);
      const [name, version, expectedH1] = lines[0].split(" "); assert.equal(expectedH1, digest);
      if (calls === 2) throw new Error("PRIVATE-MARKER");
      return { decision: "review", installationApproval: false, sourceFiles: { "secret.go": "PRIVATE-MARKER" },
        artifacts: [{ ecosystem: "Go", name, version, expectedH1, h1: digest, sha256: "a".repeat(64), status: "verified", checksumStatus: "verified",
          archiveBytes:64,sourceStatus: "partial", identityStatus: "matched", expectedGoModH1:digest,goModH1:digest,goModChecksumStatus:"verified",sourceCoverage: { complete: false,scannedFiles:1,scannedBytes:1,skippedFiles:1,reasons: ["PRIVATE-MARKER"] }, rawMetadata: "PRIVATE-MARKER" }],
        artifactCoverage: { complete: true, verified: 1, reasons: ["PRIVATE-MARKER"] }, report: { findings: [{ severity: "medium", category: "unsupported-behavior", snippet: "PRIVATE-MARKER" }] } };
    }
  });
  assert.equal(calls, 2); assert.equal(report.rows.length, 3); assert.equal(report.summary.errors, 2);
  assert.equal(report.summary.verifiedArtifacts, 1); assert.equal(report.summary.archiveChecksumsVerified, 1);
  assert.equal(report.summary.metrics, null); assert.ok(!JSON.stringify(report).includes("PRIVATE-MARKER"));
  assert.ok(!JSON.stringify(report).includes("UNVERIFIED-SIGNATURE-DATA"));
  for (const target of paths) await assert.rejects(fs.access(target));
});
test("Go result projection cannot count a different or unchecked artifact as verified", () => {
  const pin = { ...CONTROLS[0], archiveH1: digest,goModH1:digest };
  const row = { ...CONTROLS[0], ecosystem: "Go", status: "verified", expectedH1: digest, h1: digest, checksumStatus: "verified", identityStatus: "matched",expectedGoModH1:digest,goModH1:digest,goModChecksumStatus:"verified",sha256:"a".repeat(64),archiveBytes:64,sourceStatus:"completed",sourceCoverage:{complete:true,scannedFiles:1,scannedBytes:1,skippedFiles:0} };
  const result = artifact => ({ decision: "review", installationApproval: false, artifacts: [artifact] });
  assert.equal(projection(result(row), pin).artifact.status, "verified");
  assert.throws(() => projection(result({ ...row, expectedH1: "h1:" + Buffer.alloc(32, 18).toString("base64") }), pin));
  assert.throws(() => projection(result({ ...row, identityStatus: "not-verified" }), pin));
  assert.throws(() => projection(result({ ...row, checksumStatus: "not-verified" }), pin));
  assert.throws(() => projection(result({ ...row, status:"review",goModH1:"h1:"+Buffer.alloc(32,19).toString("base64") }), pin));
  for(const changed of [{ecosystem:"npm"},{sourceStatus:"not-inspected"},{sourceCoverage:undefined},{sha256:undefined},{archiveBytes:undefined},{sourceCoverage:{complete:false,scannedFiles:1,scannedBytes:1,skippedFiles:0}}]) {
    assert.throws(()=>projection(result({...row,...changed}),pin));
  }
});
