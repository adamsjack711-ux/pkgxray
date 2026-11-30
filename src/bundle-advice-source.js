"use strict";
// Advisory-only input accounting. No scanner decision or authorization uses it.
const fs = require("node:fs/promises");
const native = require("node:fs");
const path = require("node:path");
const LIMIT = 8, FILE_BYTES = 65536;
const counters = ["candidateEntries", "selectedCandidateEntries", "omittedCandidateEntries", "offeredFiles",
  "duplicateEntries", "invalidEntries", "unreadableEntries", "nonRegularEntries", "overLimitEntries", "changedEntries"];
const count = n => Number.isSafeInteger(n) && n >= 0;
function publicScope(value) {
  const fallback = { kind: "supplied-evidence", packageCoverageComplete: false, inventoryAccounting: "not-established" };
  if (!value || typeof value !== "object" || Array.isArray(value)) return fallback;
  const keys = ["version", "kind", "candidateLimit", "perFileByteLimit", ...counters, "scannerInventoryFiles",
    "knownInventoryFilesNotOffered", "scannerCoverageComplete", "packageCoverageComplete"];
  if (Object.keys(value).length !== keys.length || keys.some(k => !Object.hasOwn(value, k)) ||
      value.version !== 1 || value.kind !== "bundle-prefilter" || value.candidateLimit !== LIMIT ||
      value.perFileByteLimit !== FILE_BYTES || value.packageCoverageComplete !== false ||
      counters.some(k => !count(value[k])) || ![true, false, null].includes(value.scannerCoverageComplete) ||
      !(value.scannerInventoryFiles === null || count(value.scannerInventoryFiles)) ||
      value.selectedCandidateEntries !== Math.min(value.candidateEntries, LIMIT) ||
      value.omittedCandidateEntries !== value.candidateEntries - value.selectedCandidateEntries ||
      value.offeredFiles + value.duplicateEntries + value.invalidEntries + value.unreadableEntries +
      value.nonRegularEntries + value.overLimitEntries + value.changedEntries !== value.selectedCandidateEntries ||
      value.knownInventoryFilesNotOffered !== (value.scannerInventoryFiles === null ? null : Math.max(0, value.scannerInventoryFiles - value.offeredFiles))) return fallback;
  // Copy only the fixed scalar schema. Never forward paths, bodies or errors.
  return Object.fromEntries(keys.map(k => [k, value[k]]));
}
function validName(name) {
  return typeof name === "string" && name.length > 0 && !name.includes("..") && !name.includes("\\") &&
    !name.includes("\0") && !path.isAbsolute(name) && name === path.posix.normalize(name) && name !== ".";
}
async function readSource(root, name) {
  let current = root;
  for (const part of name.split("/").slice(0, -1)) {
    current = path.join(current, part);
    const s = await fs.lstat(current);
    if (!s.isDirectory() || s.isSymbolicLink()) return { reason: "nonRegularEntries" };
  }
  const file = path.join(root, name), first = await fs.lstat(file, { bigint: true });
  if (!first.isFile() || first.isSymbolicLink() || first.nlink !== 1n) return { reason: "nonRegularEntries" };
  if (first.size > BigInt(FILE_BYTES)) return { reason: "overLimitEntries" };
  const fd = await fs.open(file, native.constants.O_RDONLY | native.constants.O_NOFOLLOW | native.constants.O_NONBLOCK);
  try {
    const before = await fd.stat({ bigint: true });
    if (!before.isFile() || before.nlink !== 1n || before.dev !== first.dev || before.ino !== first.ino) return { reason: "changedEntries" };
    let size = 0; const chunks = [];
    for (;;) {
      const buffer = Buffer.alloc(Math.min(65536, FILE_BYTES + 1 - size));
      const { bytesRead } = await fd.read(buffer, 0, buffer.length, null);
      if (!bytesRead) break;
      size += bytesRead;
      if (size > FILE_BYTES) return { reason: "overLimitEntries" };
      chunks.push(buffer.subarray(0, bytesRead));
    }
    const after = await fd.stat({ bigint: true }), last = await fs.lstat(file, { bigint: true });
    if (before.dev !== after.dev || before.ino !== after.ino || before.size !== after.size || before.mtimeNs !== after.mtimeNs ||
        before.ctimeNs !== after.ctimeNs || last.dev !== before.dev || last.ino !== before.ino ||
        last.isSymbolicLink() || last.nlink !== 1n || BigInt(size) !== after.size) return { reason: "changedEntries" };
    return { text: Buffer.concat(chunks, size).toString("utf8") };
  } finally { await fd.close(); }
}
async function collectAdviceSource(scan) {
  const findings = Array.isArray(scan?.report?.findings) ? scan.report.findings : [];
  const candidates = [{ file: "README.md" }, ...findings].slice(0, LIMIT);
  const inventory = count(scan?.sourceCoverage?.inventoryFiles) ? scan.sourceCoverage.inventoryFiles : null;
  const scope = { version: 1, kind: "bundle-prefilter", candidateLimit: LIMIT, perFileByteLimit: FILE_BYTES,
    candidateEntries: findings.length + 1, selectedCandidateEntries: candidates.length,
    omittedCandidateEntries: Math.max(0, findings.length + 1 - LIMIT), offeredFiles: 0, duplicateEntries: 0,
    invalidEntries: 0, unreadableEntries: 0, nonRegularEntries: 0, overLimitEntries: 0, changedEntries: 0,
    scannerInventoryFiles: inventory, knownInventoryFilesNotOffered: null,
    scannerCoverageComplete: typeof scan?.sourceCoverage?.complete === "boolean" ? scan.sourceCoverage.complete : null,
    packageCoverageComplete: false };
  let root;
  try {
    if (typeof scan?.stagedPath !== "string") throw new Error("NO_STAGE");
    const s = await fs.lstat(scan.stagedPath);
    if (!s.isDirectory() || s.isSymbolicLink()) throw new Error("INVALID_STAGE");
    root = await fs.realpath(scan.stagedPath);
  } catch { root = null; }
  const sourceFiles = Object.create(null), seen = new Set();
  for (const candidate of candidates) {
    const name = candidate?.file;
    if (!validName(name)) { scope.invalidEntries++; continue; }
    if (seen.has(name)) { scope.duplicateEntries++; continue; }
    seen.add(name);
    if (!root) { scope.unreadableEntries++; continue; }
    try {
      const result = await readSource(root, name);
      if (result.reason) scope[result.reason]++;
      else { sourceFiles[name] = result.text; scope.offeredFiles++; }
    } catch { scope.unreadableEntries++; }
  }
  scope.knownInventoryFilesNotOffered = inventory === null ? null : Math.max(0, inventory - scope.offeredFiles);
  return { sourceFiles, sourceCoverage: { complete: false }, advisoryScope: scope };
}
module.exports = { collectAdviceSource, publicScope };
