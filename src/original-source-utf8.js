"use strict";

// Source snapshots retain every UTF-8 byte, including an initial BOM. Semantic
// parsers decide separately whether those characters belong to their subset.
const { TextDecoder } = require("node:util");
const utf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
function decodeOriginalSourceUtf8(bytes) {
  const text = utf8.decode(bytes);
  if (!Buffer.from(text, "utf8").equals(bytes)) throw new Error("Source UTF-8 roundtrip mismatch");
  return text;
}
module.exports = { decodeOriginalSourceUtf8 };
