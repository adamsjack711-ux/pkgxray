"use strict";

// Pure consistency proof over raw Git payloads. SHA-1 here identifies legacy Git
// objects; it is not a collision-resistance, publisher or repository-origin claim.
const crypto = require("node:crypto");
const LIMITS = Object.freeze({ maxCommitBytes: 256 * 1024, maxTreeBytes: 256 * 1024, maxTrees: 128, maxProofBytes: 4 * 1024 * 1024,
  maxEntries: 2000, maxExpandedEntries: 4000, maxDepth: 32, maxSelectedPaths: 100, maxSourceBytes: 4 * 1024 * 1024, maxSelectedBytes: 8 * 1024 * 1024, maxPathBytes: 4096 });
const OID = /^[0-9a-f]{40}$/;
// Only actual successful verifier return objects carry private selected identities.
const VERIFIED_SELECTIONS = new WeakMap();
function fail(reason) { const error = new Error(`GIT_PROOF_${reason}`); error.code = error.message; throw error; }
function shape(value, keys) {
  if (!value || Object.getPrototypeOf(value) !== Object.prototype || Object.keys(value).length !== keys.length ||
      keys.some(key => !Object.hasOwn(value, key) || !Object.hasOwn(Object.getOwnPropertyDescriptor(value, key), "value"))) fail("SCHEMA");
}
function oid(value) { if (typeof value !== "string" || !OID.test(value) || /^0+$/.test(value)) fail("OID"); return value; }
function objectId(type, bytes) { return crypto.createHash("sha1").update(`${type} ${bytes.length}\0`).update(bytes).digest("hex"); }
function decode(value, max) {
  if (typeof value !== "string" || value.length > 4 * Math.ceil(max / 3) || value.length % 4 || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) fail("BASE64");
  const bytes = Buffer.from(value, "base64");
  if (bytes.length > max) fail("BUDGET");
  if (bytes.toString("base64") !== value) fail("BASE64");
  return bytes;
}
function segment(name) {
  return name.length > 0 && name.length <= 255 && /^[A-Za-z0-9._@-]+$/.test(name) && ![".", ".."].includes(name) && !name.endsWith(".") &&
    name.toLowerCase() !== ".git" && !/^(?:con|prn|aux|nul|com[0-9]|lpt[0-9])(?:\.|$)/i.test(name);
}
function sourcePath(name) {
  return typeof name === "string" && name.length <= LIMITS.maxPathBytes && name.split("/").length <= LIMITS.maxDepth && name.split("/").every(segment);
}
function commitTree(bytes) {
  const boundary = bytes.indexOf("\n\n");
  if (boundary < 0) fail("COMMIT");
  const header = bytes.subarray(0, boundary).toString("utf8");
  if (/[\0\r\ufffd]/.test(header)) fail("COMMIT");
  const lines = header.split("\n"), first = /^tree ([0-9a-f]{40})$/.exec(lines[0]);
  if (!first) fail("COMMIT");
  for (let n = 1; n < lines.length; n++) {
    if (lines[n].startsWith(" ")) { if (n === 1) fail("COMMIT"); continue; }
    if (!/^[a-z][a-z0-9-]* .+$/.test(lines[n]) || lines[n].startsWith("tree ")) fail("COMMIT");
  }
  return oid(first[1]);
}
function readTree(bytes, state) {
  const entries = [], names = new Set(); let at = 0, previous;
  while (at < bytes.length) {
    if (++state.entries > LIMITS.maxEntries) fail("BUDGET");
    const space = bytes.indexOf(32, at), nul = bytes.indexOf(0, space + 1);
    if (space < at || space - at > 6 || nul < space + 2 || nul + 21 > bytes.length) fail("TREE");
    const mode = bytes.subarray(at, space).toString("ascii");
    if (!["40000", "100644", "100755"].includes(mode) || !bytes.subarray(at, space).equals(Buffer.from(mode))) fail("MODE");
    const rawName = bytes.subarray(space + 1, nul), name = rawName.toString("ascii");
    if (!rawName.equals(Buffer.from(name)) || !segment(name)) fail("PATH");
    if (names.has(name.toLowerCase())) fail("DUPLICATE_PATH"); names.add(name.toLowerCase());
    const order = Buffer.from(name + (mode === "40000" ? "/" : ""));
    if (previous && Buffer.compare(previous, order) >= 0) fail("TREE_ORDER"); previous = order;
    entries.push({ name, mode, oid: oid(bytes.subarray(nul + 1, nul + 21).toString("hex")) });
    at = nul + 21;
  }
  return entries;
}
function sourceBytes(value) {
  if (typeof value === "string") {
    if (value.length > LIMITS.maxSourceBytes) fail("BUDGET");
    if (/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/u.test(value)) fail("SOURCE_ENCODING");
    if (Buffer.byteLength(value) > LIMITS.maxSourceBytes) fail("BUDGET");
    return Buffer.from(value, "utf8"); // Deliberately preserve a supplied BOM.
  }
  if (!(value instanceof Uint8Array) || (typeof SharedArrayBuffer !== "undefined" && value.buffer instanceof SharedArrayBuffer)) fail("SOURCE_ENCODING");
  if (value.byteLength > LIMITS.maxSourceBytes) fail("BUDGET");
  return Buffer.from(value); // Snapshot exact bytes, including binary payloads.
}
function readProof(expectedRevision, proof) {
  oid(expectedRevision); shape(proof, ["version", "commitBase64", "trees"]);
  if (proof.version !== 1 || !Array.isArray(proof.trees) || Object.getPrototypeOf(proof.trees) !== Array.prototype || Object.keys(proof.trees).length !== proof.trees.length || proof.trees.length > LIMITS.maxTrees) fail("SCHEMA");
  const commit = decode(proof.commitBase64, LIMITS.maxCommitBytes);
  if (objectId("commit", commit) !== expectedRevision) fail("COMMIT_HASH");
  const rootTreeOid = commitTree(commit), trees = new Map(), state = { entries: 0 }; let proofBytes = commit.length;
  for (let n = 0; n < proof.trees.length; n++) {
    const descriptor = Object.getOwnPropertyDescriptor(proof.trees, String(n));
    if (!descriptor || !Object.hasOwn(descriptor, "value")) fail("SCHEMA");
    const tree = descriptor.value;
    shape(tree, ["oid", "base64"]); oid(tree.oid);
    if (trees.has(tree.oid)) fail("DUPLICATE_OBJECT");
    const bytes = decode(tree.base64, LIMITS.maxTreeBytes);
    if ((proofBytes += bytes.length) > LIMITS.maxProofBytes) fail("BUDGET");
    if (objectId("tree", bytes) !== tree.oid) fail("TREE_HASH");
    trees.set(tree.oid, readTree(bytes, state));
  }
  if (!trees.has(rootTreeOid)) fail("MISSING_ROOT_TREE");
  const reachable = new Set(), missing = new Set(); let expanded = 0;
  function visit(treeOid, depth, ancestors, prefix = "") {
    if (depth > LIMITS.maxDepth) fail("BUDGET");
    if (ancestors.has(treeOid)) fail("TREE_CYCLE");
    const entries = trees.get(treeOid);
    if (!entries) { missing.add(treeOid); return; }
    reachable.add(treeOid); const next = new Set(ancestors); next.add(treeOid);
    for (const entry of entries) {
      if (++expanded > LIMITS.maxExpandedEntries) fail("BUDGET");
      const file = prefix + entry.name; if (file.length > LIMITS.maxPathBytes) fail("BUDGET");
      if (entry.mode === "40000") visit(entry.oid, depth + 1, next, file + "/");
    }
  }
  visit(rootTreeOid, 0, new Set());
  if (reachable.size !== trees.size) fail("UNREACHABLE_TREE");
  return { rootTreeOid, trees, missing };
}
function prepareGitObjectProof(options = {}) {
  if (!options || typeof options !== "object") fail("SCHEMA");
  const { expectedRevision, proof } = options;
  const parsed = readProof(expectedRevision, proof);
  const snapshots = [];
  for (let n = 0; n < proof.trees.length; n++) snapshots.push(Object.freeze({ oid: proof.trees[n].oid, base64: proof.trees[n].base64 }));
  const snapshot = Object.freeze({ version: 1, commitBase64: proof.commitBase64, trees: Object.freeze(snapshots) });
  return Object.freeze({ proof: snapshot, inventory: Object.freeze({ revision: expectedRevision, rootTreeOid: parsed.rootTreeOid, treeInventoryComplete: parsed.missing.size === 0, verifiedTreeCount: parsed.trees.size, missingTreeCount: parsed.missing.size, wholeRepositoryVerified: false, publisherAuthenticated: false }) });
}
function verifyGitObjectProof(options = {}) {
  if (!options || typeof options !== "object") fail("SCHEMA");
  const { expectedRevision, proof, selectedSources } = options;
  const { rootTreeOid, trees, missing } = readProof(expectedRevision, proof);
  let selected;
  if (selectedSources instanceof Map) {
    const size = Object.getOwnPropertyDescriptor(Map.prototype, "size").get.call(selectedSources);
    if (size > LIMITS.maxSelectedPaths) fail("BUDGET"); selected = [...Map.prototype.entries.call(selectedSources)];
  } else {
    if (!selectedSources || ![Object.prototype, null].includes(Object.getPrototypeOf(selectedSources))) fail("SCHEMA");
    const keys = Object.keys(selectedSources); if (keys.length > LIMITS.maxSelectedPaths) fail("BUDGET");
    selected = keys.map(key => { const descriptor = Object.getOwnPropertyDescriptor(selectedSources, key); if (!Object.hasOwn(descriptor, "value")) fail("SCHEMA"); return [key, descriptor.value]; });
  }
  if (!selected.length) fail("EMPTY_SELECTION");
  let selectedBytes = 0; const selectedNames = new Set(), identities = new Map();
  for (const [file, value] of selected) {
    if (!sourcePath(file)) fail("PATH");
    if (selectedNames.has(file.toLowerCase())) fail("DUPLICATE_PATH"); selectedNames.add(file.toLowerCase());
    const bytes = sourceBytes(value); if ((selectedBytes += bytes.length) > LIMITS.maxSelectedBytes) fail("BUDGET");
    const parts = file.split("/"); let current = rootTreeOid, entry;
    for (let n = 0; n < parts.length; n++) {
      const entries = trees.get(current); if (!entries) fail("MISSING_SELECTED_TREE");
      entry = entries.find(item => item.name === parts[n]);
      if (!entry || (n < parts.length - 1 ? entry.mode !== "40000" : entry.mode === "40000")) fail("SELECTED_PATH");
      current = entry.oid;
    }
    if (objectId("blob", bytes) !== entry.oid) fail("BLOB_HASH");
    identities.set(file, Object.freeze({ revision: expectedRevision, blobOid: entry.oid, bytes: bytes.length, sha256: crypto.createHash("sha256").update(bytes).digest("hex") }));
  }
  const result = { revision: expectedRevision, rootTreeOid, selectedPathsVerified: true, treeInventoryComplete: missing.size === 0,
    wholeRepositoryVerified: false, publisherAuthenticated: false, selectedPathCount: selected.length, selectedBytes, verifiedTreeCount: trees.size, missingTreeCount: missing.size };
  const directories = new Map();
  for (const [treeOid, entries] of trees) directories.set(treeOid, Object.freeze({ revision: expectedRevision, treeOid,
    entries: Object.freeze(entries.map(entry => Object.freeze({ name: entry.name, mode: entry.mode, oid: entry.oid }))) }));
  VERIFIED_SELECTIONS.set(result, Object.freeze({ identities, directories, rootTreeOid })); return result;
}
function getVerifiedGitSourceIdentity(result, file, exactSource) {
  const identity = VERIFIED_SELECTIONS.get(result)?.identities.get(file);
  if (!identity) return undefined;
  let bytes; try { bytes = sourceBytes(exactSource); } catch { return undefined; }
  if (bytes.length !== identity.bytes || crypto.createHash("sha256").update(bytes).digest("hex") !== identity.sha256) return undefined;
  return identity;
}
function getVerifiedGitDirectoryEntries(result, directory = "") {
  const selection = VERIFIED_SELECTIONS.get(result);
  if (!selection || typeof directory !== "string" || (directory && !sourcePath(directory))) return undefined;
  let treeOid = selection.rootTreeOid;
  for (const name of directory ? directory.split("/") : []) {
    const provided = selection.directories.get(treeOid); if (!provided) return undefined;
    const entry = provided.entries.find(item => item.name === name && item.mode === "40000"); if (!entry) return undefined;
    treeOid = entry.oid;
  }
  return selection.directories.get(treeOid);
}
function publicGitObjectIntegrity(value) {
  if (!value || typeof value !== "object" || Array.isArray(value)) return undefined;
  const count = (n, max) => Number.isSafeInteger(n) && n >= 0 && n <= max ? n : null;
  const identifier = n => typeof n === "string" && OID.test(n) && !/^0+$/.test(n) ? n : null;
  const selectedPathCount = count(value.selectedPathCount, LIMITS.maxSelectedPaths);
  const selectedBytes = count(value.selectedBytes, LIMITS.maxSelectedBytes);
  const verifiedTreeCount = count(value.verifiedTreeCount, LIMITS.maxTrees);
  const missingTreeCount = count(value.missingTreeCount, LIMITS.maxExpandedEntries);
  const revision = identifier(value.revision), rootTreeOid = identifier(value.rootTreeOid);
  const consistent = value.requested === true && selectedPathCount > 0 && selectedBytes !== null && verifiedTreeCount > 0 && missingTreeCount !== null && revision !== null && rootTreeOid !== null;
  return { requested: value.requested === true, revision, rootTreeOid,
    selectedPathsVerified: value.selectedPathsVerified === true && consistent,
    treeInventoryComplete: value.treeInventoryComplete === true && value.selectedPathsVerified === true && consistent && missingTreeCount === 0,
    wholeRepositoryVerified: false, publisherAuthenticated: false, selectedPathCount, selectedBytes, verifiedTreeCount, missingTreeCount };
}
module.exports = { verifyGitObjectProof, prepareGitObjectProof, getVerifiedGitSourceIdentity, getVerifiedGitDirectoryEntries, publicGitObjectIntegrity, LIMITS };
