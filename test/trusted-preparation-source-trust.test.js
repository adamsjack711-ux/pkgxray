"use strict";
// A normal host-side revocation must not be hidden by starting the inventory
// after the original trusted documents were read. All inputs are harmless.
const test = require("node:test"), assert = require("node:assert/strict");
const fs = require("node:fs"), fsp = require("node:fs/promises"), os = require("node:os"), path = require("node:path");
const { setup } = require("../benchmark/trusted-preparation-v1/fixtures");
const identity = require("../ci/trusted-preparation-v1/identity");
const { prepareKit } = require("../ci/trusted-preparation-v1/prepare");
const ROOT = path.resolve(__dirname, "..");

test("TPR-002 source trust revocation before first inventory cannot publish older active trust", async t => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "pkgxray-preparation-source-trust-"));
  const originalReaddir = fsp.readdir;
  try {
    const fixture = setup(directory, ROOT, { fixture: "direct" }, identity.preparerBuildId(ROOT));
    const input = fs.realpathSync(fixture.source), trustFile = path.join(input, "operator/trust.json");
    let changed = false, reason;
    fsp.readdir = async function(file, ...args) {
      if (!changed && file === input) {
        const trust = JSON.parse(fs.readFileSync(trustFile));
        trust.signers.local.status = "revoked";
        fs.writeFileSync(trustFile, JSON.stringify(trust));
        changed = true;
      }
      return originalReaddir.call(this, file, ...args);
    };
    try { reason = (await prepareKit({ inputRoot: fixture.source, output: fixture.output })).reason; }
    catch (error) { reason = error.reason; }
    const outputExists = fs.existsSync(fixture.output), currentStatus = JSON.parse(fs.readFileSync(trustFile)).signers.local.status;
    const publishedStatus = outputExists ? JSON.parse(fs.readFileSync(path.join(fixture.output, "operator/trust.json"))).signers.local.status : null;
    t.diagnostic(JSON.stringify({ caseId: "TPR-002", changed, actualReason: reason, outputExists, currentStatus, publishedStatus }));
    assert.equal(changed, true);
    assert.equal(currentStatus, "revoked");
    assert.equal(reason, "PREP_INPUT_INVALID");
    assert.equal(outputExists, false);
  } finally {
    fsp.readdir = originalReaddir;
    fs.rmSync(directory, { recursive: true, force: true });
  }
  assert.equal(fsp.readdir, originalReaddir);
});
