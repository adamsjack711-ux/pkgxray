"use strict";
// npm's pinned parser, vendored with its license and file-digest inventory.
// Ranges validate a lockfile edge; they never select/download a version.
const semver = require("./vendor/semver");
const MAX_RANGE_BYTES = 4096;
function validRange(spec) {
  if (typeof spec !== "string" || !spec.trim() || Buffer.byteLength(spec) > MAX_RANGE_BYTES) return false;
  return semver.validRange(spec, { loose: false, includePrerelease: false }) !== null;
}
function satisfies(version, spec) {
  return validRange(spec) && semver.satisfies(version, spec, { loose: false, includePrerelease: false });
}
module.exports = { validRange, satisfies, validVersion: version => semver.valid(version) !== null, MAX_RANGE_BYTES };
