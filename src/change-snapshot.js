"use strict";

// Authentication of observations, never package approval. The operator supplies
// expected project bytes, current policy and trust independently of the envelope.
const fs = require("node:fs/promises");
const { constants } = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");
const { isDeepStrictEqual } = require("node:util");
const artifact = require("./artifact");
const cfg = require("./config");
const { checkedGraph, checkedPolicy, compareDependencyChanges, canonical } = require("./dependency-changes");
const { compareUpgradeFindings } = require("./upgrade-diff");
const FORMAT = "pkgxray-change-snapshot-v1", PURPOSE = "dependency-review";
const HEX = /^[a-f0-9]{64}$/;
// Deliberately bounded pilot support, not a parser for all SPDX expressions.
const SUPPORTED_LICENSES = Object.freeze(["MIT", "ISC", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "0BSD", "Unlicense", "MPL-2.0", "GPL-2.0-only", "GPL-3.0-only", "LGPL-2.1-only", "LGPL-3.0-only", "AGPL-3.0-only"]);
const object = v => Boolean(v && typeof v === "object" && !Array.isArray(v));
const hash = bytes => crypto.createHash("sha256").update(bytes).digest("hex");
const fingerprint = value => hash(canonical(value));
function fail(reason) { const e = new Error(reason); e.reason = reason; throw e; }
function exact(value, keys, reason = "UPDATE_SNAPSHOT_INVALID") {
  if (!object(value) || !isDeepStrictEqual(Object.keys(value).sort(), [...keys].sort())) fail(reason);
}
function fresh(doc, reason) {
  const start = Date.parse(doc?.issuedAt), end = Date.parse(doc?.validUntil), now = Date.now();
  if (typeof doc?.issuedAt !== "string" || typeof doc?.validUntil !== "string" ||
      !Number.isFinite(start) || !Number.isFinite(end) || start > now || end <= now || end <= start) fail(reason);
}
async function readBytes(file, max = 8 * 1024 * 1024) {
  const initial = await fs.lstat(file);
  if (!initial.isFile() || initial.isSymbolicLink() || initial.nlink !== 1 || initial.size > max) fail("UPDATE_SNAPSHOT_INPUT_INVALID");
  const fd = await fs.open(file, constants.O_RDONLY | (constants.O_NOFOLLOW || 0) | (constants.O_NONBLOCK || 0));
  try {
    const stat = await fd.stat();
    if (!stat.isFile() || stat.nlink !== 1 || stat.ino !== initial.ino || stat.dev !== initial.dev || stat.size > max) fail("UPDATE_SNAPSHOT_INPUT_INVALID");
    const chunks = []; let total = 0;
    while (true) {
      const chunk = Buffer.alloc(65536), { bytesRead } = await fd.read(chunk, 0, chunk.length, null);
      if (!bytesRead) break;
      total += bytesRead; if (total > max) fail("UPDATE_SNAPSHOT_INPUT_INVALID");
      chunks.push(chunk.subarray(0, bytesRead));
    }
    return Buffer.concat(chunks);
  } finally { await fd.close(); }
}
function parseJson(bytes) {
  const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  const result = JSON.parse(text);
  // JSON.parse accepts duplicate keys. Detect them before consuming a signed or
  // protected document; decoding keys also catches escaped duplicate spellings.
  const tokens = text.match(/"(?:[^"\\]|\\.)*"|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|true|false|null|[{}\[\]:,]/g) || [];
  let i = 0;
  function value(depth) {
    if (depth > 100) fail("UPDATE_SNAPSHOT_INPUT_INVALID");
    const token = tokens[i++];
    if (token === "{") {
      const keys = new Set();
      if (tokens[i] !== "}") while (true) {
        const key = JSON.parse(tokens[i++]);
        if (keys.has(key)) fail("UPDATE_SNAPSHOT_INPUT_INVALID");
        keys.add(key); i++; value(depth + 1);
        if (tokens[i++] !== ",") break;
      }
      else i++;
    } else if (token === "[") {
      if (tokens[i] !== "]") while (true) { value(depth + 1); if (tokens[i++] !== ",") break; }
      else i++;
    }
  }
  value(0);
  if (i !== tokens.length) fail("UPDATE_SNAPSHOT_INPUT_INVALID");
  return result;
}
async function readJson(file) { return parseJson(await readBytes(file)); }
function cleanRuntime() {
  // This rejects a contaminated invocation; preloads can execute before this
  // check. The operator must launch a trusted Node with a clean environment.
  if (process.env.NODE_OPTIONS || process.env.NODE_PATH || process.execArgv.some(arg => /^(?:--require(?:=|$)|-r(?:.|$)|--import(?:=|$)|--(?:experimental-)?loader(?:=|$))/.test(arg))) fail("UPDATE_SNAPSHOT_CONTEXT_INVALID");
}
async function loadContext(options) {
  cleanRuntime();
  let scanPolicy, reviewPolicy;
  try {
    scanPolicy = await readJson(options.scanPolicy); fresh(scanPolicy, "UPDATE_SNAPSHOT_POLICY_INVALID");
    reviewPolicy = checkedPolicy(await readJson(options.policy));
    if (scanPolicy.schemaVersion !== 1 || !Array.isArray(scanPolicy.scannerBuilds) || !scanPolicy.scannerBuilds.includes(artifact.BUILD_ID) ||
        !Number.isSafeInteger(scanPolicy.maxAgeSeconds) || scanPolicy.maxAgeSeconds < 1 || scanPolicy.maxAgeSeconds > 604800 ||
        !isDeepStrictEqual(scanPolicy.scannerConfig, cfg.DEFAULTS)) fail("UPDATE_SNAPSHOT_POLICY_INVALID");
  } catch { fail("UPDATE_SNAPSHOT_POLICY_INVALID"); }
  let input;
  try {
    const manifestBytes = await readBytes(path.join(options.project, "package.json"));
    const lockBytes = await readBytes(path.join(options.project, "package-lock.json"));
    const manifest = parseJson(manifestBytes), lock = parseJson(lockBytes);
    const graph = checkedGraph({ schemaVersion: 1, manifest, lock }, reviewPolicy);
    const pick = (v, names) => Object.fromEntries(names.filter(k => Object.hasOwn(v, k)).map(k => [k, v[k]]));
    const projectedManifest = pick(manifest, ["dependencies", "devDependencies"]);
    const projectedLock = { lockfileVersion: 3, packages: { "": pick(lock.packages[""], ["dependencies", "devDependencies"]) } };
    for (const [location, node] of graph.nodes) projectedLock.packages[location] = pick(node.entry, ["version", "resolved", "integrity", "dependencies"]);
    input = { manifest, lock, manifestBytes, lockBytes, packages: [...graph.nodes.values()], projectedManifest, projectedLock };
  } catch { fail("UPDATE_SNAPSHOT_INPUT_INVALID"); }
  return { input, scanPolicy, scanPolicySha256: fingerprint(scanPolicy), reviewPolicy, reviewPolicySha256: fingerprint(reviewPolicy) };
}
function makeEnvelope(body, signerId, key) {
  const payload = { format: FORMAT, purpose: PURPOSE, signerId, body };
  return { ...payload, signature: crypto.sign(null, Buffer.from(canonical(payload)), key).toString("base64") };
}
function snapshotIdentity(envelope) {
  const { signature, ...payload } = envelope;
  return fingerprint(payload);
}
function validateObservations(body, context) {
  const reason = "UPDATE_SNAPSHOT_EVIDENCE_INVALID";
  exact(body.snapshot, ["schemaVersion", "manifest", "lock", "evidence"], reason);
  if (body.snapshot.schemaVersion !== 1 || !isDeepStrictEqual(body.snapshot.manifest, context.input.projectedManifest) ||
      !isDeepStrictEqual(body.snapshot.lock, context.input.projectedLock) || !object(body.snapshot.evidence) || !Array.isArray(body.artifacts)) fail(reason);
  const nodes = new Map(context.input.packages.map(p => [p.location, p]));
  if (body.artifacts.length !== nodes.size || !isDeepStrictEqual(Object.keys(body.snapshot.evidence).sort(), [...nodes.keys()].sort())) fail(reason);
  const seen = new Set();
  for (const item of body.artifacts) {
    exact(item, ["location", "name", "version", "integrity", "archiveSha256"], reason);
    const node = nodes.get(item.location);
    if (!node || seen.has(item.location) || item.name !== node.name || item.version !== node.version || item.integrity !== node.entry.integrity || !HEX.test(item.archiveSha256)) fail(reason);
    seen.add(item.location);
    const e = body.snapshot.evidence[item.location];
    exact(e, ["binding", "observedAt", "validUntil", "manifest", "outcome", "observationReceipt", "metadataCoverage"], reason);
    exact(e.binding, ["name", "version", "integrity", "artifactSha256"], reason);
    if (!isDeepStrictEqual(e.binding, { name: node.name, version: node.version, integrity: node.entry.integrity, artifactSha256: item.archiveSha256 })) fail(reason);
    fresh({ issuedAt: e.observedAt, validUntil: e.validUntil }, reason);
    if (Date.parse(e.observedAt) < Date.parse(body.issuedAt) - 604800000 || Date.parse(e.observedAt) > Date.parse(body.issuedAt) || Date.parse(e.validUntil) < Date.parse(body.validUntil)) fail(reason);
    exact(e.observationReceipt, ["analysisSha256", "evidenceSha256"], reason);
    if (!Object.values(e.observationReceipt).every(v => typeof v === "string" && HEX.test(v))) fail(reason);
    if (!isDeepStrictEqual(e.metadataCoverage, { ownership: "unavailable", provenance: "unavailable" })) fail(reason);
    exact(e.manifest, ["scripts", "license", "maintainers", "provenance"], reason);
    if (!object(e.manifest.scripts) || Object.entries(e.manifest.scripts).some(([key, v]) => !["preinstall", "install", "postinstall"].includes(key) || typeof v !== "string" || !/^sha256:[a-f0-9]{64}$/.test(v)) ||
        typeof e.manifest.license !== "string" || !SUPPORTED_LICENSES.includes(e.manifest.license) ||
        !isDeepStrictEqual(e.manifest.maintainers, []) || !isDeepStrictEqual(e.manifest.provenance, { status: "unavailable" })) fail(reason);
    exact(e.outcome, ["assessment", "report"], reason);
    const a = e.outcome.assessment;
    exact(a, ["engine", "policySha256", "checks", "authorization", "decision"], reason);
    exact(a.engine, ["name", "version", "buildId"], reason);
    exact(a.checks, ["source", "vulnerabilities", "directDependencies", "provenance"], reason);
    exact(a.authorization, ["mandatoryHoldReasons", "behavioralCoverage", "explicitOverride"], reason);
    if (a.engine.name !== "pkgxray" || a.engine.version !== require("../package.json").version || a.engine.buildId !== artifact.BUILD_ID ||
        a.policySha256 !== fingerprint(context.scanPolicy.scannerConfig) || !["allow", "review", "block"].includes(a.decision) ||
        a.checks.source !== "completed" || a.checks.vulnerabilities !== "completed" || a.checks.directDependencies !== "not-requested" || a.checks.provenance !== "not-requested" ||
        a.authorization.behavioralCoverage !== "completed" || !isDeepStrictEqual(a.authorization.mandatoryHoldReasons, []) || a.authorization.explicitOverride !== false) fail(reason);
    exact(e.outcome.report, ["projectionVersion", "findings"], reason);
    if (e.outcome.report.projectionVersion !== 1 || !Array.isArray(e.outcome.report.findings) || e.outcome.report.findings.length > 2000) fail(reason);
    for (const f of e.outcome.report.findings) {
      exact(f, ["category", "severity", "identitySha256", "fileSha256", "line"], reason);
      if (!/^[a-z][a-z0-9-]{0,127}$/.test(f.category) || !["high", "medium", "low", "info"].includes(f.severity) || !HEX.test(f.identitySha256) || !HEX.test(f.fileSha256) || !Number.isSafeInteger(f.line) || f.line < 1 || f.line > 1000000000) fail(reason);
    }
    if (compareUpgradeFindings(e.outcome, e.outcome).status !== "compared") fail(reason);
  }
}
async function verifySnapshot(options) {
  let envelope;
  try { envelope = await readJson(options.snapshot); }
  catch (e) { fail(e.code === "ENOENT" ? "UPDATE_SNAPSHOT_MISSING" : "UPDATE_SNAPSHOT_INVALID"); }
  exact(envelope, ["format", "purpose", "signerId", "body", "signature"]);
  if (envelope.format !== FORMAT || envelope.purpose !== PURPOSE || typeof envelope.signerId !== "string" || !/^[A-Za-z0-9_.-]{1,80}$/.test(envelope.signerId)) fail("UPDATE_SNAPSHOT_INVALID");
  let trust;
  try {
    trust = await readJson(options.trust); fresh(trust, "UPDATE_SNAPSHOT_TRUST_INVALID");
    exact(trust, ["schemaVersion", "issuedAt", "validUntil", "signers", "revokedSnapshots"], "UPDATE_SNAPSHOT_TRUST_INVALID");
    if (trust.schemaVersion !== 1 || !object(trust.signers) || !Array.isArray(trust.revokedSnapshots) || trust.revokedSnapshots.some(v => typeof v !== "string" || !HEX.test(v))) fail("UPDATE_SNAPSHOT_TRUST_INVALID");
  } catch { fail("UPDATE_SNAPSHOT_TRUST_INVALID"); }
  const signer = Object.hasOwn(trust.signers, envelope.signerId) ? trust.signers[envelope.signerId] : null;
  if (!signer || signer.status !== "active" || !Array.isArray(signer.purposes) || !signer.purposes.includes(PURPOSE)) fail("UPDATE_SNAPSHOT_SIGNER_UNTRUSTED");
  fresh(signer, "UPDATE_SNAPSHOT_SIGNER_UNTRUSTED");
  let valid = false;
  try {
    const key = crypto.createPublicKey(signer.publicKey), { signature, ...payload } = envelope;
    const sig = Buffer.from(signature, "base64");
    valid = key.asymmetricKeyType === "ed25519" && sig.length === 64 && sig.toString("base64") === signature && crypto.verify(null, Buffer.from(canonical(payload)), key, sig);
  } catch { /* Verification errors never reveal submitted material. */ }
  if (!valid) fail("UPDATE_SNAPSHOT_SIGNATURE_INVALID");
  const identity = snapshotIdentity(envelope);
  if (trust.revokedSnapshots.includes(identity)) fail("UPDATE_SNAPSHOT_REVOKED");
  const body = envelope.body;
  exact(body, ["schemaVersion", "scannerBuildId", "scanPolicySha256", "reviewPolicySha256", "manifestSha256", "lockfileSha256", "issuedAt", "validUntil", "vulnerabilityEvidenceSha256", "snapshot", "artifacts"]);
  if (body.schemaVersion !== 1) fail("UPDATE_SNAPSHOT_INVALID");
  fresh(body, "UPDATE_SNAPSHOT_STALE");
  if (body.scannerBuildId !== artifact.BUILD_ID) fail("UPDATE_SNAPSHOT_BUILD_MISMATCH");
  const context = await loadContext(options);
  if (body.scanPolicySha256 !== context.scanPolicySha256 || body.reviewPolicySha256 !== context.reviewPolicySha256) fail("UPDATE_SNAPSHOT_POLICY_INVALID");
  if (body.manifestSha256 !== hash(context.input.manifestBytes) || body.lockfileSha256 !== hash(context.input.lockBytes)) fail("UPDATE_SNAPSHOT_INPUT_MISMATCH");
  if (!HEX.test(body.vulnerabilityEvidenceSha256) || Date.parse(body.validUntil) > Date.parse(context.scanPolicy.validUntil) || Date.parse(body.validUntil) - Date.parse(body.issuedAt) > context.scanPolicy.maxAgeSeconds * 1000) fail("UPDATE_SNAPSHOT_POLICY_INVALID");
  validateObservations(body, context);
  return { snapshot: body.snapshot, snapshotSha256: identity, body, context, trustSha256: fingerprint(trust), signerId: envelope.signerId };
}
async function compareAuthenticatedChanges(options) {
  const before = await verifySnapshot({ ...options, snapshot: options.before, project: options.beforeProject });
  const after = await verifySnapshot({ ...options, snapshot: options.after, project: options.afterProject });
  if (before.trustSha256 !== after.trustSha256 || before.context.scanPolicySha256 !== after.context.scanPolicySha256 || before.context.reviewPolicySha256 !== after.context.reviewPolicySha256) fail("UPDATE_SNAPSHOT_POLICY_INVALID");
  // No mutable project/policy/trust input may switch between verification and
  // comparison. A protected workflow must also keep its checkouts immutable.
  for (const [verified, project] of [[before, options.beforeProject], [after, options.afterProject]]) {
    if (hash(await readBytes(path.join(project, "package.json"))) !== verified.body.manifestSha256 || hash(await readBytes(path.join(project, "package-lock.json"))) !== verified.body.lockfileSha256) fail("UPDATE_SNAPSHOT_INPUT_MISMATCH");
  }
  if (fingerprint(await readJson(options.trust)) !== before.trustSha256 || fingerprint(await readJson(options.scanPolicy)) !== before.context.scanPolicySha256 || fingerprint(await readJson(options.policy)) !== before.context.reviewPolicySha256) fail("UPDATE_SNAPSHOT_POLICY_INVALID");
  const result = compareDependencyChanges(before.snapshot, after.snapshot, after.context.reviewPolicy);
  return { ...result, evidenceAuthenticated: true, evidenceTrust: "Signed scanner observations verified against independently supplied project bytes, local trust and policies; not installation approval.",
    snapshots: { before: before.snapshotSha256, after: after.snapshotSha256 }, scannerBuildId: artifact.BUILD_ID,
    metadataCoverage: { ownership: "unavailable", provenance: "unavailable" } };
}
module.exports = { readBytes, readJson, parseJson, loadContext, canonical, hash, fingerprint, fail, fresh, makeEnvelope, snapshotIdentity, verifySnapshot, compareAuthenticatedChanges, SUPPORTED_LICENSES };
