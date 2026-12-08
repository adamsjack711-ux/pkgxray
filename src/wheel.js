"use strict";

// Wheel ZIP reader. No target code or external extractor is invoked. Only
// stored/deflated single-disk ZIP32 archives are supported; ambiguous paths,
// links, encryption and ZIP64 fail closed. Limits apply before decompression.
const fs = require("node:fs/promises");
const path = require("node:path");
const zlib = require("node:zlib");
const { TextDecoder } = require("node:util");
const utf8 = new TextDecoder("utf-8", { fatal: true });
const CRC_TABLE = Array.from({ length: 256 }, (_, i) => {
  for (let bit = 0; bit < 8; bit++) i = (i & 1) ? (0xedb88320 ^ (i >>> 1)) : i >>> 1;
  return i >>> 0;
});
function crc32(bytes) {
  let crc = 0xffffffff;
  for (const byte of bytes) crc = CRC_TABLE[(crc ^ byte) & 255] ^ (crc >>> 8);
  return (crc ^ 0xffffffff) >>> 0;
}
function reject(reason) { throw new Error(`Wheel rejected: ${reason}`); }

function members(bytes, options = {}) {
  const maxEntries = options.maxEntries ?? 20000;
  const maxBytes = options.maxBytes ?? 256 * 1024 * 1024;
  const maxFileBytes = options.maxFileBytes ?? 64 * 1024 * 1024;
  let end = -1;
  for (let i = bytes.length - 22; i >= Math.max(0, bytes.length - 65557); i--) {
    if (bytes.readUInt32LE(i) === 0x06054b50 && i + 22 + bytes.readUInt16LE(i + 20) === bytes.length) { end = i; break; }
  }
  if (end < 0) reject("missing ZIP directory");
  const count = bytes.readUInt16LE(end + 10);
  const size = bytes.readUInt32LE(end + 12), offset = bytes.readUInt32LE(end + 16);
  if (bytes.readUInt16LE(end + 4) || bytes.readUInt16LE(end + 6) || bytes.readUInt16LE(end + 8) !== count ||
      count === 0xffff || size === 0xffffffff || offset === 0xffffffff || offset + size !== end) reject("unsupported ZIP directory (multi-disk or ZIP64)");
  if (!count || count > maxEntries) reject("entry limit exceeded or empty archive");
  const result = [], names = new Map(), ranges = [];
  let cursor = offset, total = 0;
  for (let n = 0; n < count; n++) {
    if (cursor + 46 > end || bytes.readUInt32LE(cursor) !== 0x02014b50) reject("invalid central header");
    const flags = bytes.readUInt16LE(cursor + 8), method = bytes.readUInt16LE(cursor + 10);
    const crc = bytes.readUInt32LE(cursor + 16), compressed = bytes.readUInt32LE(cursor + 20), length = bytes.readUInt32LE(cursor + 24);
    const nameSize = bytes.readUInt16LE(cursor + 28), extra = bytes.readUInt16LE(cursor + 30), comment = bytes.readUInt16LE(cursor + 32);
    const local = bytes.readUInt32LE(cursor + 42), mode = bytes.readUInt32LE(cursor + 38) >>> 16;
    if ((flags & ~0x080e) || ![0, 8].includes(method) || bytes.readUInt16LE(cursor + 34) ||
        [compressed, length, local].includes(0xffffffff)) reject("unsupported entry (encryption, method or ZIP64)");
    if (!nameSize || nameSize > 1024 || cursor + 46 + nameSize + extra + comment > end) reject("invalid entry name");
    const rawName = bytes.subarray(cursor + 46, cursor + 46 + nameSize);
    let name;
    try { name = utf8.decode(rawName); } catch { reject("non-UTF-8 entry name"); }
    if (!Buffer.from(name, "utf8").equals(rawName)) reject("non-canonical entry name encoding");
    if (!(flags & 0x0800) && rawName.some(b => b > 127)) reject("ambiguous entry encoding");
    const directory = name.endsWith("/");
    const parts = (directory ? name.slice(0, -1) : name).split("/");
    if (parts.some(p => !p || p === "." || p === ".." || /[. ]$/.test(p) || /^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i.test(p)) ||
        /[\\:\x00-\x1f\x7f-\x9f]/.test(name) || name.normalize("NFC") !== name) reject("unsafe entry path");
    const kind = mode & 0o170000;
    if (kind && kind !== (directory ? 0o040000 : 0o100000)) reject("links and special files are unsupported");
    const key = parts.join("/").toLowerCase();
    if (names.has(key)) reject("duplicate or case-colliding path");
    names.set(key, directory);
    if (length > maxFileBytes || (total += length) > maxBytes) reject("uncompressed byte limit exceeded");
    if (directory && (length || compressed)) reject("directory has data");
    if (local + 30 > offset || bytes.readUInt32LE(local) !== 0x04034b50 ||
        bytes.readUInt16LE(local + 6) !== flags || bytes.readUInt16LE(local + 8) !== method) reject("invalid local header");
    const localName = bytes.readUInt16LE(local + 26), localExtra = bytes.readUInt16LE(local + 28);
    const start = local + 30 + localName + localExtra, finish = start + compressed;
    if (finish > offset || !bytes.subarray(local + 30, local + 30 + localName).equals(rawName)) reject("local/central name mismatch or invalid data range");
    let rangeEnd = finish;
    if (flags & 8) {
      let descriptor = finish;
      if (descriptor + 4 <= offset && bytes.readUInt32LE(descriptor) === 0x08074b50) descriptor += 4;
      if (descriptor + 12 > offset || bytes.readUInt32LE(descriptor) !== crc || bytes.readUInt32LE(descriptor + 4) !== compressed || bytes.readUInt32LE(descriptor + 8) !== length) reject("invalid data descriptor");
      rangeEnd = descriptor + 12;
    } else if (bytes.readUInt32LE(local + 14) !== crc || bytes.readUInt32LE(local + 18) !== compressed || bytes.readUInt32LE(local + 22) !== length) reject("local/central size or CRC mismatch");
    ranges.push([local, rangeEnd]);
    result.push({ name, directory, method, crc, length, start, finish });
    cursor += 46 + nameSize + extra + comment;
  }
  if (cursor !== end) reject("directory size mismatch");
  for (const [name] of names) {
    const parts = name.split("/");
    for (let i = 1; i < parts.length; i++) if (names.get(parts.slice(0, i).join("/")) === false) reject("file/directory collision");
  }
  ranges.sort((a, b) => a[0] - b[0]);
  // No hidden local entries or prefixes. Only listed members and their optional
  // data descriptors may precede the central directory.
  let next = 0;
  for (const [start, finish] of ranges) { if (start !== next) reject("overlapping or unlisted ZIP data"); next = finish; }
  if (next !== offset) reject("unlisted ZIP data");
  return result;
}

function decodeMember(bytes, member) {
  const input = bytes.subarray(member.start, member.finish);
  const output = member.method === 0 ? input : zlib.inflateRawSync(input, { maxOutputLength: Math.max(1, member.length) });
  if (output.length !== member.length || crc32(output) !== member.crc) reject("entry size or CRC mismatch");
  return output;
}

async function extractWheel(archivePath, destination, options = {}) {
  const handle = await fs.open(archivePath, "r");
  let bytes;
  try {
    const stat = await handle.stat();
    const cap = options.maxArchiveBytes ?? 64 * 1024 * 1024;
    if (!stat.isFile() || stat.size > cap) reject("archive byte limit exceeded");
    // Bound the actual read, including if the source grows after stat.
    const buffer = Buffer.alloc(stat.size + 1);
    let read = 0;
    while (read < buffer.length) { const r = await handle.read(buffer, read, buffer.length - read, read); if (!r.bytesRead) break; read += r.bytesRead; }
    if (read !== stat.size) reject("archive changed during read");
    bytes = buffer.subarray(0, read);
  } finally { await handle.close(); }
  const entries = members(bytes, options);
  let record;
  if (options.verifyRecord) {
    const records = entries.filter(e => !e.directory && /^[^/]+\.dist-info\/RECORD$/.test(e.name));
    if (records.length !== 1) reject("exactly one top-level .dist-info/RECORD is required");
    const { parseWheelRecord, RECORD_MAX_BYTES } = require("./wheel-record");
    if (records[0].length > RECORD_MAX_BYTES) reject("record byte limit exceeded");
    record = parseWheelRecord(decodeMember(bytes, records[0]), entries, records[0].name);
  }
  // A new private directory prevents pre-existing symlinks from redirecting
  // writes. Archive mode bits are never applied and wheel paths aren't spread
  // into the host's site-packages or script directories.
  await fs.mkdir(destination, { mode: 0o700 });
  for (const member of entries) {
    const target = path.join(destination, member.name);
    if (member.directory) { await fs.mkdir(target, { recursive: true, mode: 0o700 }); continue; }
    const output = decodeMember(bytes, member);
    if (record) require("./wheel-record").verifyRecordMember(record.records, member, output);
    await fs.mkdir(path.dirname(target), { recursive: true, mode: 0o700 });
    await fs.writeFile(target, output, { flag: "wx", mode: 0o600 });
  }
  return { recordIntegrity: record ? { ...record.summary, status: "verified" } : { status: "not-requested" } };
}

module.exports = { extractWheel, crc32 };
