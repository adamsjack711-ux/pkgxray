"use strict";

// These documents are copied into a public kit. Authentication alone does not
// establish that their unused fields or PEM trailers are safe to publish.
const crypto = require("node:crypto");
const { isDeepStrictEqual } = require("node:util");
const { readBytes, parseJson, fresh, hash, SUPPORTED_LICENSES } = require("../../src/change-snapshot");
const { checkedPolicy } = require("../../src/dependency-changes");
const { DEFAULTS } = require("../../src/config");
const { BUILD_ID } = require("../../src/artifact");
const REASON = "PREP_PUBLIC_INVALID";
const object = value => Boolean(value && typeof value === "object" && !Array.isArray(value));
function invalid() { const error = new Error(REASON); error.reason = REASON; throw error; }
function exact(value, fields) {
  if (!object(value) || !isDeepStrictEqual(Object.keys(value).sort(), [...fields].sort())) invalid();
}
function hex(value) { return typeof value === "string" && value.length === 64 && !/[^a-f0-9]/.test(value); }
function uniqueArray(value, maximum, minimum = 0) {
  if (!Array.isArray(value) || value.length < minimum || value.length > maximum || new Set(value).size !== value.length) invalid();
}
function interval(value, current) {
  for (const field of ["issuedAt", "validUntil"]) {
    const date = value[field];
    if (typeof date !== "string" || date.length > 32 || new Date(date).toISOString() !== date) invalid();
  }
  if (Date.parse(value.validUntil) <= Date.parse(value.issuedAt)) invalid();
  if (current) fresh(value, REASON);
}
function scanPolicy(value) {
  exact(value, ["schemaVersion", "issuedAt", "validUntil", "scannerBuilds", "scannerConfig", "maxAgeSeconds"]);
  if (value.schemaVersion !== 1 || !isDeepStrictEqual(value.scannerConfig, DEFAULTS) ||
      !Number.isSafeInteger(value.maxAgeSeconds) || value.maxAgeSeconds < 1 || value.maxAgeSeconds > 604800) invalid();
  interval(value, true);
  uniqueArray(value.scannerBuilds, 100, 1);
  if (!value.scannerBuilds.every(hex) || !value.scannerBuilds.includes(BUILD_ID)) invalid();
}
function reviewPolicy(value) {
  const fields = ["schemaVersion", "allowedRegistries", "requiredEvidence", "rules"];
  if (object(value) && Object.hasOwn(value, "deniedLicenses")) fields.push("deniedLicenses");
  exact(value, fields);
  checkedPolicy(value);
  uniqueArray(value.allowedRegistries, 100, 1);
  uniqueArray(value.requiredEvidence, 3, 2);
  if (Object.keys(value.rules).length > 2000 || Object.keys(value.rules).some(category => /[^a-z0-9-]/.test(category))) invalid();
  if (Object.hasOwn(value, "deniedLicenses")) {
    uniqueArray(value.deniedLicenses, SUPPORTED_LICENSES.length);
    if (!value.deniedLicenses.every(license => SUPPORTED_LICENSES.includes(license))) invalid();
  }
}
function trust(value) {
  exact(value, ["schemaVersion", "issuedAt", "validUntil", "signers", "revokedSnapshots"]);
  if (value.schemaVersion !== 1 || !object(value.signers) || Object.keys(value.signers).length > 100) invalid();
  interval(value, true);
  uniqueArray(value.revokedSnapshots, 10000);
  if (!value.revokedSnapshots.every(hex)) invalid();
  for (const [id, signer] of Object.entries(value.signers)) {
    if (!id || id.length > 80 || /[^A-Za-z0-9_.-]/.test(id)) invalid();
    exact(signer, ["status", "purposes", "issuedAt", "validUntil", "publicKey"]);
    if (!["active", "revoked"].includes(signer.status) || !isDeepStrictEqual(signer.purposes, ["dependency-review"])) invalid();
    // Rotation history may be expired, revoked, or not yet active. Whether a
    // selected signer is currently trusted is the orchestrator's separate gate.
    interval(signer, false);
    if (typeof signer.publicKey !== "string" || signer.publicKey.length > 4096) invalid();
    const key = crypto.createPublicKey(signer.publicKey);
    if (key.asymmetricKeyType !== "ed25519" || key.export({ type: "spki", format: "pem" }) !== signer.publicKey) invalid();
  }
}
async function loadPublicDocuments(options) {
  try {
    exact(options, ["scanPolicy", "policy", "trust"]);
    const documents = {}, bytes = {}, sha256 = {};
    for (const [name, validate] of [["scanPolicy", scanPolicy], ["policy", reviewPolicy], ["trust", trust]]) {
      if (typeof options[name] !== "string" || !options[name]) invalid();
      bytes[name] = await readBytes(options[name]);
      documents[name] = parseJson(bytes[name]);
      validate(documents[name]); sha256[name] = hash(bytes[name]);
    }
    return { documents, bytes, sha256 };
  } catch { invalid(); }
}

module.exports = { loadPublicDocuments };
