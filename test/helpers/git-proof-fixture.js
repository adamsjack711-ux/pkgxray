"use strict";
// Inert raw Git objects only; no git, shell, filesystem or target execution.
const crypto = require("node:crypto");
function oid(type, bytes) {
  return crypto.createHash("sha1").update(`${type} ${bytes.length}\0`).update(bytes).digest("hex");
}
function gitProofFixture(files) {
  const root = new Map(), trees = [];
  for (const [file, content] of Object.entries(files)) {
    const parts = file.split("/"); let node = root;
    for (const part of parts.slice(0, -1)) { if (!node.has(part)) node.set(part, new Map()); node = node.get(part); }
    const bytes = Buffer.isBuffer(content) ? content : Buffer.from(content, "utf8");
    node.set(parts.at(-1), { oid: oid("blob", bytes) });
  }
  function writeTree(node) {
    const entries = [...node].sort(([a, av], [b, bv]) => Buffer.compare(Buffer.from(a + (av instanceof Map ? "/" : "")), Buffer.from(b + (bv instanceof Map ? "/" : ""))));
    const body = Buffer.concat(entries.map(([name, value]) => {
      const directory = value instanceof Map, hash = directory ? writeTree(value) : value.oid;
      return Buffer.concat([Buffer.from(`${directory ? "40000" : "100644"} ${name}\0`), Buffer.from(hash, "hex")]);
    }));
    const hash = oid("tree", body); trees.push({ oid: hash, base64: body.toString("base64") }); return hash;
  }
  const rootTreeOid = writeTree(root);
  const commit = Buffer.from(`tree ${rootTreeOid}\nauthor Inert Fixture <fixture@example.invalid> 1 +0000\ncommitter Inert Fixture <fixture@example.invalid> 1 +0000\n\nInert test snapshot\n`);
  return { expectedRevision: oid("commit", commit), rootTreeOid, proof: { version: 1, commitBase64: commit.toString("base64"), trees } };
}
module.exports = { gitProofFixture };
