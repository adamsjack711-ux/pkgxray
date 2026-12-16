"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const { verifyGitObjectProof: verify, publicGitObjectIntegrity: project, LIMITS } = require("../src/git-object-proof");
function hash(kind, data) { return crypto.createHash("sha1").update(`${kind} ${data.length}\0`).update(data).digest("hex"); }
function tree(entries) { return Buffer.concat(entries.map(([mode, name, id]) => Buffer.concat([Buffer.from(`${mode} ${name}\0`), Buffer.from(id, "hex")]))); }
function fixture({ body = Buffer.from("original inert source\n"), rootEntries, extras = [], commitText } = {}) {
  const blob = hash("blob", body), child = tree([["100644", "main.js", blob]]), childId = hash("tree", child);
  const root = tree(rootEntries || [["40000", "dist", childId]]), rootId = hash("tree", root);
  const commit = Buffer.from(commitText || `tree ${rootId}\nauthor Fixture <fixture@example.invalid> 0 +0000\ncommitter Fixture <fixture@example.invalid> 0 +0000\n\ninert fixture\n`);
  return { expectedRevision: hash("commit", commit), proof: { version: 1, commitBase64: commit.toString("base64"), trees: [{ oid: rootId, base64: root.toString("base64") }, { oid: childId, base64: child.toString("base64") }, ...extras] }, selectedSources: { "dist/main.js": body }, rootId, childId, blob, body };
}
function reject(input, code) { assert.throws(() => verify(input), error => error.code === `GIT_PROOF_${code}` && error.message === error.code); }
test("exact raw objects bind selected binary or unchanged UTF8 bytes without filesystem effects", () => {
  for (const body of [Buffer.from("inert UTF8 café\n"), Buffer.from([0, 255, 128, 13]), Buffer.from("\ufeffinert BOM")]) {
    const f = fixture({ body }); const result = verify(f);
    assert.equal(result.selectedPathsVerified, true); assert.equal(result.treeInventoryComplete, true);
    assert.equal(result.selectedBytes, body.length); assert.equal(result.wholeRepositoryVerified, false); assert.equal(result.publisherAuthenticated, false);
    assert.equal(JSON.stringify(result).includes("main.js"), false);
    if (body[0] !== 0) assert.deepEqual(verify({ ...f, selectedSources: new Map([["dist/main.js", body.toString("utf8")]]) }), result);
  }
});
test("separately supplied revision, raw object type/length and exact source spelling cannot be substituted", () => {
  const f = fixture(); reject({ ...f, expectedRevision: "1".repeat(40) }, "COMMIT_HASH");
  reject({ ...f, selectedSources: { "dist/main.js": "changed inert source" } }, "BLOB_HASH");
  const bom = fixture({ body: Buffer.from("\ufeffinert") }); reject({ ...bom, selectedSources: { "dist/main.js": "inert" } }, "BLOB_HASH");
  reject({ ...f, selectedSources: { "dist/main.js": "\ud800" } }, "SOURCE_ENCODING");
  reject({ ...f, selectedSources: { "dist/main.js": { type: "Buffer", data: [...f.body] } } }, "SOURCE_ENCODING");
  reject({ ...f, proof: { ...f.proof, commitBase64: Buffer.from(JSON.stringify({ tree: f.rootId })).toString("base64") } }, "COMMIT_HASH");
  const wrong = { ...f.proof.trees[0], oid: hash("blob", Buffer.from(f.proof.trees[0].base64, "base64")) };
  reject({ ...f, proof: { ...f.proof, trees: [wrong] } }, "TREE_HASH");
});
test("partial tree inventory can verify selected paths but never invent whole-repository completeness", () => {
  const absent = "2".repeat(40), f = fixture({ rootEntries: [["40000", "dist", fixture().childId], ["40000", "vendor", absent]] });
  const r = verify(f); assert.equal(r.selectedPathsVerified, true); assert.equal(r.treeInventoryComplete, false); assert.equal(r.missingTreeCount, 1);
  reject({ ...f, selectedSources: { "vendor/main.js": "inert" } }, "MISSING_SELECTED_TREE");
  reject({ ...f, proof: { ...f.proof, trees: f.proof.trees.slice(1) } }, "MISSING_ROOT_TREE");
  reject({ ...f, selectedSources: {} }, "EMPTY_SELECTION");
  const extra = tree([]); reject({ ...f, proof: { ...f.proof, trees: [...f.proof.trees, { oid: hash("tree", extra), base64: "" }] } }, "UNREACHABLE_TREE");
});
test("tree modes/order/portable names/duplicate aliases and malformed raw records are rejected", () => {
  const blob = fixture().blob;
  for (const mode of ["040000", "120000", "160000", "100664"]) reject(fixture({ rootEntries: [[mode, "main.js", blob]] }), "MODE");
  reject(fixture({ rootEntries: [["0100644", "main.js", blob]] }), "TREE");
  for (const name of [".git", ".GIT", "..", ".", "a/b", "a\\b", "A:", "aux.txt", "a.", "a b", "é"]) reject(fixture({ rootEntries: [["100644", name, blob]] }), "PATH");
  reject(fixture({ rootEntries: [["100644", "A", blob], ["100644", "a", blob]] }), "DUPLICATE_PATH");
  reject(fixture({ rootEntries: [["100644", "z", blob], ["100644", "a", blob]] }), "TREE_ORDER");
  // Git compares a directory as if suffixed with slash: dist.js precedes dist/.
  const f = fixture({ rootEntries: [["100644", "dist.js", blob], ["40000", "dist", fixture().childId]] }); assert.equal(verify(f).selectedPathsVerified, true);
  const malformed = Buffer.from("100644 missing-terminator");
  const rootId = hash("tree", malformed), commit = Buffer.from(`tree ${rootId}\n\nmessage`);
  reject({ expectedRevision: hash("commit", commit), proof: { version: 1, commitBase64: commit.toString("base64"), trees: [{ oid: rootId, base64: malformed.toString("base64") }] }, selectedSources: { x: "x" } }, "TREE");
});
test("commit tree binding, canonical base64, duplicated objects and source path casing remain strict", () => {
  const f = fixture();
  for (const text of [`tree ${f.rootId}\ntree ${f.rootId}\n\nx`, `author x\ntree ${f.rootId}\n\nx`, `tree ${f.rootId}\r\n\nx`, `tree ${f.rootId}`]) reject(fixture({ commitText: text }), "COMMIT");
  reject({ ...f, proof: { ...f.proof, commitBase64: f.proof.commitBase64 + "\n" } }, "BASE64");
  reject({ ...f, proof: { ...f.proof, trees: [...f.proof.trees, f.proof.trees[0]] } }, "DUPLICATE_OBJECT");
  for (const path of ["/dist/main.js", "./dist/main.js", "dist//main.js", "dist/../main.js", "dist\\main.js"]) reject({ ...f, selectedSources: { [path]: f.body } }, "PATH");
  reject({ ...f, selectedSources: { "Dist/main.js": f.body } }, "SELECTED_PATH");
  reject({ ...f, selectedSources: { "dist/main.js": f.body, "DIST/main.js": f.body } }, "DUPLICATE_PATH");
});
test("fixed budgets bound inputs, tree DAG expansion, source snapshots and shared memory", () => {
  const f = fixture(); reject({ ...f, proof: { ...f.proof, trees: Array(LIMITS.maxTrees + 1).fill(f.proof.trees[0]) } }, "SCHEMA");
  reject({ ...f, selectedSources: Object.fromEntries(Array.from({ length: 101 }, (_, n) => [`x${n}`, ""])) }, "BUDGET");
  reject({ ...f, selectedSources: { "dist/main.js": Buffer.alloc(LIMITS.maxSourceBytes + 1) } }, "BUDGET");
  reject({ ...f, selectedSources: { "dist/main.js": new Uint8Array(new SharedArrayBuffer(1)) } }, "SOURCE_ENCODING");
  const entries = Array.from({ length: 2001 }, (_, n) => ["100644", `x${String(n).padStart(4, "0")}`, f.blob]); reject(fixture({ rootEntries: entries }), "BUDGET");
  const leaf = tree([["100644", "main.js", f.blob]]), trees = [{ oid: hash("tree", leaf), base64: leaf.toString("base64") }]; let current = trees[0].oid;
  for (let n = 0; n < 13; n++) { const bytes = tree([["40000", "a", current], ["40000", "b", current]]); current = hash("tree", bytes); trees.push({ oid: current, base64: bytes.toString("base64") }); }
  const commit = Buffer.from(`tree ${current}\n\nx`); reject({ ...f, expectedRevision: hash("commit", commit), proof: { version: 1, commitBase64: commit.toString("base64"), trees } }, "BUDGET");
});
test("public projection is fixed, source-free and cannot upgrade poisoned/inconsistent counters", () => {
  const r = verify(fixture()), p = project({ ...r, requested: true, rawProof: "private", path: "private", source: "private", publisherAuthenticated: true, wholeRepositoryVerified: true });
  assert.deepEqual(p, { requested: true, ...r }); assert.equal(JSON.stringify(p).includes("private"), false);
  assert.equal(project({ ...r, selectedPathCount: 0 }).selectedPathsVerified, false);
  assert.equal(project({ ...r, missingTreeCount: 1 }).treeInventoryComplete, false);
  assert.equal(project({ ...r, selectedBytes: Infinity }).selectedBytes, null);
  assert.equal(project({ ...r, revision: "not-an-oid" }).selectedPathsVerified, false);
  assert.equal(project(r).selectedPathsVerified, false);
  assert.equal(project({ ...r, requested: true, selectedPathsVerified: false }).treeInventoryComplete, false);
  assert.equal(project(null), undefined);
});
test("known Git blob identity and every byte ceiling are independent of fixture reconstruction", () => {
  const known = fixture({ body: Buffer.from("hello world\n") });
  assert.equal(known.blob, "3b18e512dba79e4c8300dd08aeb37f8e728b8dad"); assert.equal(verify(known).selectedPathsVerified, true);
  const f = fixture();
  reject({ ...f, proof: { ...f.proof, commitBase64: Buffer.alloc(LIMITS.maxCommitBytes + 1).toString("base64") } }, "BUDGET");
  reject({ ...f, proof: { ...f.proof, trees: [{ oid: f.rootId, base64: Buffer.alloc(LIMITS.maxTreeBytes + 1).toString("base64") }] } }, "BUDGET");
  const body = Buffer.alloc(LIMITS.maxSourceBytes, 97), blob = hash("blob", body);
  const many = fixture({ body, rootEntries: [["100644", "a", blob], ["100644", "b", blob], ["100644", "c", blob]] });
  // Unused fixture child is omitted; all root entries refer to exact same blob.
  many.proof.trees = many.proof.trees.slice(0, 1);
  assert.equal(verify({ ...many, selectedSources: { a: body, b: body } }).selectedBytes, LIMITS.maxSelectedBytes);
  reject({ ...many, selectedSources: { a: body, b: body, c: body } }, "BUDGET");
  const value = Object.create(null); Object.defineProperty(value, "dist/main.js", { enumerable: true, get() { throw new Error("getter must not run"); } });
  reject({ ...f, selectedSources: value }, "SCHEMA");
  let current = f.childId; const trees = [f.proof.trees[1]];
  for (let n = 0; n < LIMITS.maxDepth + 1; n++) { const raw = tree([["40000", "d", current]]); current = hash("tree", raw); trees.push({ oid: current, base64: raw.toString("base64") }); }
  const commit = Buffer.from(`tree ${current}\n\nx`);
  reject({ ...f, expectedRevision: hash("commit", commit), proof: { version: 1, commitBase64: commit.toString("base64"), trees } }, "BUDGET");
});
test("proof preparation validates all raw objects and returns an immutable snapshot without selected-byte claims", () => {
  const { prepareGitObjectProof } = require("../src/git-object-proof"), f = fixture(), original = structuredClone(f.proof);
  const prepared = prepareGitObjectProof({ expectedRevision: f.expectedRevision, proof: original });
  assert.equal(Object.hasOwn(prepared.inventory, "selectedPathsVerified"), false); assert.equal(prepared.inventory.treeInventoryComplete, true);
  assert.equal(prepared.inventory.publisherAuthenticated, false); assert.equal(prepared.inventory.wholeRepositoryVerified, false);
  original.commitBase64 = ""; original.trees.length = 0; assert.equal(verify({ ...f, proof: prepared.proof }).selectedPathsVerified, true);
  assert.throws(() => { prepared.proof.trees[0].base64 = ""; }, TypeError);
  const poisoned = structuredClone(f.proof); Object.defineProperty(poisoned.trees[0], "base64", { enumerable: true, get() { assert.fail("proof getter executed"); } });
  assert.throws(() => prepareGitObjectProof({ expectedRevision: f.expectedRevision, proof: poisoned }), error => error.code === "GIT_PROOF_SCHEMA");
});
test("ordinary at-sign tree and selected path segments support scoped namespaces without path aliases", () => {
  const { gitProofFixture } = require("./helpers/git-proof-fixture");
  const files = { "@scope/package/index.js": "const inertScopedFixture = 1;\n", "notes@v1.txt": "inert at-sign filename\n" }, f = gitProofFixture(files);
  const verified = verify({ expectedRevision: f.expectedRevision, proof: f.proof, selectedSources: files });
  assert.equal(verified.selectedPathCount, 2); assert.equal(verified.treeInventoryComplete, true); assert.equal(verified.publisherAuthenticated, false);
  for (const name of ["@scope:pkg", "@scope\\pkg", "@scope%2fpkg", "@scope?pkg", "@scope pkg", "@scope\npkg", "@scope.", ".git", "..", "@scope/../pkg"]) reject(fixture({ rootEntries: [["100644", name, fixture().blob]] }), "PATH");
  reject(fixture({ rootEntries: [["100644", "@Scope", fixture().blob], ["100644", "@scope", fixture().blob]] }), "DUPLICATE_PATH");
});
test("only actual successful verifier objects carry immutable selected identities; JSON and public mutation cannot promote authority", () => {
  const { getVerifiedGitSourceIdentity } = require("../src/git-object-proof"), f = fixture(), result = verify(f);
  const identity = getVerifiedGitSourceIdentity(result, "dist/main.js", f.body);
  assert.equal(identity.revision, f.expectedRevision); assert.equal(identity.blobOid, f.blob); assert.equal(Object.isFrozen(identity), true);
  assert.equal(getVerifiedGitSourceIdentity(JSON.parse(JSON.stringify(result)), "dist/main.js", f.body), undefined);
  assert.equal(getVerifiedGitSourceIdentity({ ...result }, "dist/main.js", f.body), undefined);
  assert.equal(getVerifiedGitSourceIdentity(result, "dist/main.js", "different source"), undefined);
  result.revision = "0".repeat(40); result.selectedPathsVerified = false;
  assert.equal(getVerifiedGitSourceIdentity(result, "dist/main.js", f.body), identity);
  assert.equal(identity.revision, f.expectedRevision);
  assert.equal(getVerifiedGitSourceIdentity(result, "missing.js", f.body), undefined);
});
test("private direct-directory namespace distinguishes verified empty/absent names from missing trees and copied public claims", () => {
  const { getVerifiedGitDirectoryEntries } = require("../src/git-object-proof"), f = fixture(), verified = verify(f);
  const root = getVerifiedGitDirectoryEntries(verified, ""); assert.equal(root.revision, f.expectedRevision); assert.equal(root.treeOid, f.rootId); assert.equal(root.entries[0].name, "dist");
  const directory = getVerifiedGitDirectoryEntries(verified, "dist"); assert.equal(directory.entries[0].name, "main.js"); assert.equal(directory.entries.some(entry => entry.name === "package.json"), false);
  assert.equal(Object.isFrozen(directory), true); assert.equal(Object.isFrozen(directory.entries), true); assert.equal(Object.isFrozen(directory.entries[0]), true); assert.throws(() => directory.entries.push({}), TypeError);
  assert.equal(getVerifiedGitDirectoryEntries({ ...verified }, "dist"), undefined); assert.equal(getVerifiedGitDirectoryEntries(verified, "missing"), undefined); assert.equal(getVerifiedGitDirectoryEntries(verified, "../dist"), undefined);
  const incomplete = fixture({ rootEntries: [["40000", "dist", f.childId], ["40000", "unprovided", "2".repeat(40)]] }), partial = verify(incomplete);
  assert.equal(getVerifiedGitDirectoryEntries(partial, "unprovided"), undefined);
  const empty = Buffer.alloc(0), emptyOid = hash("tree", empty), withEmpty = fixture({ rootEntries: [["40000", "dist", f.childId], ["40000", "empty", emptyOid]], extras: [{ oid: emptyOid, base64: "" }] });
  assert.deepEqual(getVerifiedGitDirectoryEntries(verify(withEmpty), "empty").entries, []);
  verified.revision = "0".repeat(40); assert.equal(getVerifiedGitDirectoryEntries(verified, "").revision, f.expectedRevision);
});
