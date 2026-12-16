"use strict";
// Pure inert USTAR/gzip construction; no target or compiler subprocess.
const zlib = require("node:zlib");
const crypto = require("node:crypto");
const { gitProofFixture } = require("./git-proof-fixture");
function tar(entries) {
  const chunks = [];
  for (const entry of entries) {
    const header = Buffer.alloc(512), content = Buffer.from(entry.content || ""), type = entry.type || "0";
    if (Buffer.byteLength(entry.name) > 100) throw new Error("inert fixture name too long");
    header.write(entry.name, 0, 100); header.write("0000644\0", 100); header.write("0000000\0", 108); header.write("0000000\0", 116);
    header.write((type === "0" ? content.length : 0).toString(8).padStart(11, "0") + "\0", 124); header.write("00000000000\0", 136);
    header.fill(32, 148, 156); header.write(type, 156); if (entry.link) header.write(entry.link, 157, 100);
    header.write("ustar\0", 257); header.write("00", 263);
    header.write([...header].reduce((a, b) => a + b, 0).toString(8).padStart(6, "0") + "\0 ", 148);
    chunks.push(header); if (type === "0") chunks.push(content, Buffer.alloc((512 - content.length % 512) % 512));
  }
  return zlib.gzipSync(Buffer.concat([...chunks, Buffer.alloc(1024)]));
}
function actionFixture(options = {}) {
  const files = { "action.yml": "name: inert fixture\nruns:\n  using: node20\n  main: dist/main.js\n", "dist/main.js": "const inert = 1;\n", ...options.files };
  const git = gitProofFixture(options.proofFiles || files), prefix = options.prefix || `fixture-${git.expectedRevision}`;
  const entries = options.entries || Object.entries(files).map(([name, content]) => ({ name: `${prefix}/${name}`, content }));
  const bytes = tar(entries);
  return { bytes, files, input: { owner: "fixture-owner", repository: "fixture", revision: git.expectedRevision,
    expectedArchiveSHA256: crypto.createHash("sha256").update(bytes).digest("hex"), gitObjectProof: git.proof } };
}
module.exports = { actionFixture, tar };
