"use strict";
const test = require("node:test"), assert = require("node:assert/strict");
const fs = require("node:fs/promises"), path = require("node:path"), os = require("node:os"), crypto = require("node:crypto");
const { DEFAULTS } = require("../src/config");
const { BUILD_ID } = require("../src/artifact");
const load = options => require("../ci/trusted-preparation-v1/public-documents").loadPublicDocuments(options);
const marker = "SYNTHETIC_PRIVATE_PUBLIC_DOCUMENT_MARKER_18273645";
const digest = bytes => crypto.createHash("sha256").update(bytes).digest("hex");

async function fixture(t) {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "pkgxray-public-documents-")); t.after(() => fs.rm(root, { recursive: true, force: true }));
  const key = crypto.generateKeyPairSync("ed25519");
  const issuedAt = new Date(Date.now() - 1000).toISOString(), validUntil = new Date(Date.now() + 3600000).toISOString();
  const documents = {
    scanPolicy: { schemaVersion: 1, issuedAt, validUntil, scannerBuilds: [BUILD_ID], scannerConfig: structuredClone(DEFAULTS), maxAgeSeconds: 3600 },
    policy: { schemaVersion: 1, allowedRegistries: ["https://registry.fixture"], requiredEvidence: ["source", "vulnerabilities"], rules: {} },
    trust: { schemaVersion: 1, issuedAt, validUntil, signers: { fixture: { status: "active", purposes: ["dependency-review"], issuedAt, validUntil, publicKey: key.publicKey.export({ type: "spki", format: "pem" }) } }, revokedSnapshots: [] }
  };
  const paths = Object.fromEntries(Object.keys(documents).map(name => [name, path.join(root, name + ".json")]));
  const write = async () => { for (const [name, value] of Object.entries(documents)) await fs.writeFile(paths[name], JSON.stringify(value)); };
  await write();
  return { root, key, documents, paths, write };
}
async function refused(f) { await assert.rejects(load(f.paths), e => e.reason === "PREP_PUBLIC_INVALID" && e.message === "PREP_PUBLIC_INVALID"); }

test("returns exact canonical public documents, original bytes and independent byte digests", async t => {
  const f = await fixture(t), before = Object.fromEntries(await Promise.all(Object.entries(f.paths).map(async ([name, file]) => [name, await fs.readFile(file)])));
  const result = await load(f.paths);
  assert.deepEqual(result.documents, f.documents);
  for (const [name, bytes] of Object.entries(before)) {
    assert.ok(Buffer.isBuffer(result.bytes[name])); assert.deepEqual(result.bytes[name], bytes);
    assert.equal(result.sha256[name], digest(bytes)); assert.deepEqual(await fs.readFile(f.paths[name]), bytes);
  }
});

test("private or unknown fields are rejected in every copied document and signer", async t => {
  for (const target of ["scanPolicy", "policy", "trust", "signer"]) {
    const f = await fixture(t), value = target === "signer" ? f.documents.trust.signers.fixture : f.documents[target];
    value.privateKey = marker; await f.write(); await refused(f);
  }
});

test("private PEM, appended private PEM or prose and noncanonical PEM are refused", async t => {
  for (const kind of ["private", "appended-private", "appended-prose", "noncanonical"]) {
    const f = await fixture(t), signer = f.documents.trust.signers.fixture;
    const privateKey = f.key.privateKey.export({ type: "pkcs8", format: "pem" });
    if (kind === "private") signer.publicKey = privateKey;
    if (kind === "appended-private") signer.publicKey += privateKey;
    if (kind === "appended-prose") signer.publicKey += marker;
    if (kind === "noncanonical") signer.publicKey = signer.publicKey.trim();
    await f.write(); await refused(f);
  }
});

test("unused signers cannot hide extra private fields or appended key material", async t => {
  for (const kind of ["extra", "trailer"]) {
    const f = await fixture(t); f.documents.trust.signers.unused = structuredClone(f.documents.trust.signers.fixture);
    if (kind === "extra") f.documents.trust.signers.unused.secret = marker;
    else f.documents.trust.signers.unused.publicKey += f.key.privateKey.export({ type: "pkcs8", format: "pem" });
    await f.write(); await refused(f);
  }
});

test("only canonical Ed25519 public keys are supported", async t => {
  const f = await fixture(t), ec = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  f.documents.trust.signers.fixture.publicKey = ec.publicKey.export({ type: "spki", format: "pem" }); await f.write(); await refused(f);
});

test("top-level freshness and canonical ISO intervals fail closed", async t => {
  for (const [doc, field, value] of [["scanPolicy", "issuedAt", "2026-01-01"], ["trust", "validUntil", "2000-01-01T00:00:00.000Z"], ["trust", "issuedAt", "2099-01-01T00:00:00.000Z"], ["scanPolicy", "validUntil", "invalid"]]) {
    const f = await fixture(t); f.documents[doc][field] = value; await f.write(); await refused(f);
  }
});

test("valid expired and revoked rotation records remain public without selecting them", async t => {
  const f = await fixture(t);
  f.documents.trust.signers.old = { ...f.documents.trust.signers.fixture, status: "revoked", issuedAt: "2000-01-01T00:00:00.000Z", validUntil: "2000-01-02T00:00:00.000Z" };
  f.documents.trust.signers.future = { ...f.documents.trust.signers.fixture, issuedAt: "2099-01-01T00:00:00.000Z", validUntil: "2099-01-02T00:00:00.000Z" };
  await f.write(); const result = await load(f.paths); assert.equal(result.documents.trust.signers.old.status, "revoked");
});

test("review policy license labels and category/evidence namespaces cannot carry arbitrary strings", async t => {
  for (const change of [p => { p.deniedLicenses = ["PRIVATE-LICENSE-MARKER-73925"]; p.rules["license-policy-violation"] = "block"; }, p => p.rules["install-hook\n"] = "block", p => p.requiredEvidence.push("source")]) {
    const f = await fixture(t); change(f.documents.policy); await f.write(); await refused(f);
  }
  const f = await fixture(t); f.documents.policy.deniedLicenses = ["MIT"]; f.documents.policy.rules["license-policy-violation"] = "block";
  f.documents.policy.requiredEvidence.push("provenance"); await f.write();
  assert.deepEqual((await load(f.paths)).documents.policy.deniedLicenses, ["MIT"]);
});

test("signer record dates still require canonical nonempty intervals", async t => {
  for (const change of [s => s.issuedAt = "yesterday", s => s.validUntil = s.issuedAt, s => s.validUntil = "2000-01-01T00:00:00.000Z"]) {
    const f = await fixture(t); change(f.documents.trust.signers.fixture); await f.write(); await refused(f);
  }
});

test("scanner build IDs, exact configuration and maximum age are bounded", async t => {
  for (const change of [s => s.scannerBuilds = [], s => s.scannerBuilds = ["a".repeat(64)], s => s.scannerBuilds.push(BUILD_ID), s => s.scannerBuilds.push(marker), s => s.scannerConfig.scanErrorPolicy = "fail-open", s => s.maxAgeSeconds = 0, s => s.maxAgeSeconds = 604801]) {
    const f = await fixture(t); change(f.documents.scanPolicy); await f.write(); await refused(f);
  }
});

test("signer identifiers, statuses, purposes and record counts are bounded", async t => {
  for (const change of [d => d.signers.fixture.status = marker, d => d.signers.fixture.purposes = [marker], d => d.signers.fixture.purposes.push("dependency-review"), d => d.signers["bad\nidentifier"] = d.signers.fixture, d => d.signers = Object.fromEntries(Array.from({ length: 101 }, (_, i) => ["signer" + i, d.signers.fixture]))]) {
    const f = await fixture(t); change(f.documents.trust); await f.write(); await refused(f);
  }
});

test("revocations must be unique bounded exact digests", async t => {
  for (const value of [[marker], ["a".repeat(64), "a".repeat(64)], Array.from({ length: 10001 }, () => "b".repeat(64))]) {
    const f = await fixture(t); f.documents.trust.revokedSnapshots = value; await f.write(); await refused(f);
  }
});

test("duplicate JSON keys and source-file aliases do not enter a kit", async t => {
  const f = await fixture(t), original = await fs.readFile(f.paths.trust, "utf8");
  await fs.writeFile(f.paths.trust, original.replace('{"schemaVersion":1', '{"schemaVersion":1,"schemaVersion":1'));
  await refused(f);
  await fs.writeFile(f.paths.trust, original);
  const alias = path.join(f.root, "alias.json"); await fs.symlink(f.paths.trust, alias); f.paths.trust = alias; await refused(f);
});
