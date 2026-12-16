"use strict";

// Integrity consistency inside a wheel, not publisher authentication. RECORD
// and its hashes are package-controlled; the registry digest remains separate.
const crypto = require("node:crypto");
const { TextDecoder } = require("node:util");
const utf8 = new TextDecoder("utf-8", { fatal: true });
const RECORD_MAX_BYTES = 8 * 1024 * 1024;
const ALGORITHMS = Object.freeze({ sha256: 32, sha384: 48, sha512: 64 });
function reject(reason) { throw new Error(`Wheel RECORD rejected: ${reason}`); }

function csvRow(line) {
  if (line.length > 4096 || /[\r\n\0]/.test(line)) reject("invalid CSV row");
  const fields = [];
  let index = 0;
  while (true) {
    let field = "";
    if (line[index] === '"') {
      index++;
      let closed = false;
      while (index < line.length) {
        const char = line[index++];
        if (char !== '"') { field += char; continue; }
        if (line[index] === '"') { field += '"'; index++; continue; }
        closed = true; break;
      }
      if (!closed || (index < line.length && line[index] !== ",")) reject("malformed CSV quoting");
    } else {
      const comma = line.indexOf(",", index), end = comma < 0 ? line.length : comma;
      field = line.slice(index, end); index = end;
      if (field.includes('"')) reject("malformed CSV quoting");
    }
    fields.push(field);
    if (fields.length > 3) reject("RECORD rows must have three fields");
    if (index === line.length) break;
    index++;
  }
  if (fields.length !== 3) reject("RECORD rows must have three fields");
  return fields;
}

function parseWheelRecord(bytes, entries, recordPath) {
  if (bytes.length > RECORD_MAX_BYTES) reject("record byte limit exceeded");
  let text;
  try { text = utf8.decode(bytes); } catch { reject("record is not UTF-8"); }
  if (!Buffer.from(text, "utf8").equals(bytes)) reject("non-canonical record encoding");
  const files = new Map(entries.filter(e => !e.directory).map(e => [e.name, e]));
  const signatures = [recordPath + ".jws", recordPath + ".p7s"];
  const rows = text.split(/\r?\n/, entries.length + 2);
  if (rows[rows.length - 1] === "") rows.pop();
  if (!rows.length || rows.length > entries.length) reject("invalid row count");
  const records = new Map(), algorithms = new Set();
  for (const line of rows) {
    const [file, hash, size] = csvRow(line);
    if (!file || !files.has(file) || signatures.includes(file)) reject("record names an absent, directory or signature member");
    if (records.has(file)) reject("duplicate record path");
    if (file === recordPath) {
      if (hash || size) reject("RECORD must not hash or size itself");
      records.set(file, null); continue;
    }
    const match = /^(sha256|sha384|sha512)=([A-Za-z0-9_-]+)$/.exec(hash);
    if (!match) reject("missing or unsupported secure hash");
    const algorithm = match[1], digest = Buffer.from(match[2], "base64url");
    if (digest.length !== ALGORITHMS[algorithm] || digest.toString("base64url") !== match[2]) reject("non-canonical digest");
    if (!/^(?:0|[1-9]\d*)$/.test(size) || !Number.isSafeInteger(Number(size)) || Number(size) !== files.get(file).length) reject("member size mismatch");
    records.set(file, { algorithm, digest }); algorithms.add(algorithm);
  }
  for (const file of files.keys()) if (!signatures.includes(file) && !records.has(file)) reject("archive member is not recorded");
  return { records, summary: { status: "pending", recordPath, filesVerified: records.size - 1,
    algorithms: [...algorithms].sort(), signatureFiles: signatures.filter(file => files.has(file)),
    signatureVerification: "not-performed", publisherAuthenticated: false } };
}

function verifyRecordMember(records, member, bytes) {
  const expected = records.get(member.name);
  if (!expected) return; // RECORD itself and deprecated signature files.
  const actual = crypto.createHash(expected.algorithm).update(bytes).digest();
  if (!crypto.timingSafeEqual(actual, expected.digest)) reject("member hash mismatch");
}
module.exports = { parseWheelRecord, verifyRecordMember, RECORD_MAX_BYTES };
