'use strict';
// Narrow ZIP reader: in-memory data only, never extracts or starts a process.
const fs = require('node:fs/promises');
const { constants } = require('node:fs');
const path = require('node:path');
const zlib = require('node:zlib');
const crypto = require('node:crypto');
const LIMITS = Object.freeze({ archive: 32 * 1024 * 1024, entries: 2000, entry: 4 * 1024 * 1024, total: 64 * 1024 * 1024, ratio: 200 });
const sha256 = bytes => crypto.createHash('sha256').update(bytes).digest('hex');
const CRC_TABLE = Uint32Array.from({ length: 256 }, (_, value) => {
  let crc = value;
  for (let k = 0; k < 8; k++) crc = (crc >>> 1) ^ (0xedb88320 & -(crc & 1));
  return crc >>> 0;
});
function crc32(bytes) {
  let crc = 0xffffffff;
  for (const byte of bytes) crc = (crc >>> 8) ^ CRC_TABLE[(crc ^ byte) & 255];
  return (crc ^ 0xffffffff) >>> 0;
}
function safePath(name) {
  if (!name || name.length > 1024 || /[\\\x00-\x1f\x7f:\u202a-\u202e\u2066-\u2069\u200b-\u200f\ufeff]/.test(name) || name.startsWith('/') || name.normalize('NFC') !== name) throw Error('Unsafe archive path');
  const parts = name.replace(/\/$/, '').split('/');
  if (parts.some(p => !p || p === '.' || p === '..' || /[. ]$/.test(p) || /^(con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i.test(p))) throw Error('Unsafe archive path');
  return name;
}
function readZip(bytes) {
  if (!Buffer.isBuffer(bytes) || bytes.length > LIMITS.archive || bytes.length < 22) throw Error('Archive size outside limits');
  function need(start, length, end = bytes.length) { if (!Number.isSafeInteger(start) || start < 0 || length < 0 || start + length > end) throw Error('Truncated ZIP'); }
  let eocd = -1;
  for (let at = bytes.length - 22; at >= Math.max(0, bytes.length - 65557); at--) {
    if (bytes.readUInt32LE(at) === 0x06054b50 && at + 22 + bytes.readUInt16LE(at + 20) === bytes.length) { eocd = at; break; }
  }
  if (eocd < 0) throw Error('Missing ZIP directory');
  const count = bytes.readUInt16LE(eocd + 10), cdSize = bytes.readUInt32LE(eocd + 12), cdStart = bytes.readUInt32LE(eocd + 16);
  if (bytes.readUInt16LE(eocd + 4) || bytes.readUInt16LE(eocd + 6) || bytes.readUInt16LE(eocd + 8) !== count || count === 65535 || cdSize === 0xffffffff || cdStart === 0xffffffff) throw Error('Multi-disk/ZIP64 unsupported');
  if (count > LIMITS.entries || cdStart + cdSize !== eocd) throw Error('ZIP directory outside limits');
  const entries = new Map(), names = new Set(), regions = [];
  let cursor = cdStart, total = 0;
  for (let i = 0; i < count; i++) {
    need(cursor, 46, eocd);
    if (bytes.readUInt32LE(cursor) !== 0x02014b50) throw Error('Invalid ZIP directory entry');
    const flags = bytes.readUInt16LE(cursor + 8), method = bytes.readUInt16LE(cursor + 10), crc = bytes.readUInt32LE(cursor + 16);
    const compressed = bytes.readUInt32LE(cursor + 20), size = bytes.readUInt32LE(cursor + 24);
    const nameLen = bytes.readUInt16LE(cursor + 28), extraLen = bytes.readUInt16LE(cursor + 30), commentLen = bytes.readUInt16LE(cursor + 32);
    const attrs = bytes.readUInt32LE(cursor + 38), offset = bytes.readUInt32LE(cursor + 42);
    if (flags & ~0x080e || flags & 1 || ![0, 8].includes(method) || bytes.readUInt16LE(cursor + 34)) throw Error('Encrypted or unsupported ZIP entry');
    if (size > LIMITS.entry || compressed > LIMITS.archive || size > Math.max(1, compressed) * LIMITS.ratio || (total += size) > LIMITS.total) throw Error('Expanded ZIP exceeds limits');
    need(cursor + 46, nameLen + extraLen + commentLen, eocd);
    const rawName = bytes.subarray(cursor + 46, cursor + 46 + nameLen);
    const name = safePath(new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(rawName));
    if (!(flags & 0x800) && rawName.some(b => b > 127)) throw Error('Non-UTF8 ZIP names unsupported');
    const folded = name.replace(/\/$/, '').toLowerCase();
    if (names.has(folded)) throw Error('Duplicate/colliding archive path');
    names.add(folded);
    // Reject ZIP64 and Unicode path overrides; one authoritative name only.
    let extra = cursor + 46 + nameLen, extraEnd = extra + extraLen;
    while (extra < extraEnd) { need(extra, 4, extraEnd); const id = bytes.readUInt16LE(extra), n = bytes.readUInt16LE(extra + 2); need(extra + 4, n, extraEnd); if ([1, 0x7075].includes(id)) throw Error('ZIP64/path overrides unsupported'); extra += n + 4; }
    const mode = attrs >>> 16, kind = mode & 0xf000;
    if (kind && kind !== 0x8000 && kind !== 0x4000) throw Error('Links/special archive entries rejected');
    if ((kind === 0x4000 || attrs & 0x10) && !name.endsWith('/')) throw Error('Ambiguous directory entry');
    need(offset, 30, cdStart);
    if (bytes.readUInt32LE(offset) !== 0x04034b50 || bytes.readUInt16LE(offset + 6) !== flags || bytes.readUInt16LE(offset + 8) !== method) throw Error('ZIP local header mismatch');
    const localName = bytes.readUInt16LE(offset + 26), localExtra = bytes.readUInt16LE(offset + 28);
    need(offset + 30, localName + localExtra, cdStart);
    if (!bytes.subarray(offset + 30, offset + 30 + localName).equals(rawName)) throw Error('ZIP local path mismatch');
    let localAt = offset + 30 + localName, localEnd = localAt + localExtra;
    while (localAt < localEnd) {
      need(localAt, 4, localEnd); const id = bytes.readUInt16LE(localAt), length = bytes.readUInt16LE(localAt + 2);
      need(localAt + 4, length, localEnd);
      if ([1, 0x7075].includes(id)) throw Error('ZIP64/local path overrides unsupported');
      localAt += 4 + length;
    }
    if (!(flags & 8) && (bytes.readUInt32LE(offset + 14) !== crc || bytes.readUInt32LE(offset + 18) !== compressed || bytes.readUInt32LE(offset + 22) !== size)) throw Error('ZIP local size/CRC mismatch');
    const start = offset + 30 + localName + localExtra;
    need(start, compressed, cdStart);
    let end = start + compressed;
    if (flags & 8) {
      need(end, 12, cdStart);
      if (bytes.readUInt32LE(end) === 0x08074b50) { end += 4; need(end, 12, cdStart); }
      if (bytes.readUInt32LE(end) !== crc || bytes.readUInt32LE(end + 4) !== compressed || bytes.readUInt32LE(end + 8) !== size) throw Error('Invalid ZIP data descriptor');
      end += 12;
    }
    regions.push([offset, end]);
    const packed = bytes.subarray(start, start + compressed);
    let data = packed;
    if (method === 0 && compressed !== size) throw Error('Stored ZIP size mismatch');
    if (method === 8) {
      const inflated = zlib.inflateRawSync(packed, { maxOutputLength: Math.max(1, size), info: true });
      if (inflated.engine.bytesWritten !== compressed) throw Error('Unconsumed ZIP deflate bytes');
      data = inflated.buffer;
    }
    if (data.length !== size || crc32(data) !== crc) throw Error('ZIP content size/CRC mismatch');
    if (name.endsWith('/') && (data.length || (kind && kind !== 0x4000))) throw Error('Invalid directory');
    if (!name.endsWith('/')) entries.set(name, { path: name, data, size, mode, sha256: sha256(data) });
    cursor += 46 + nameLen + extraLen + commentLen;
  }
  if (cursor !== eocd) throw Error('Unexpected ZIP directory bytes');
  regions.sort((a, b) => a[0] - b[0]);
  for (let i = 1; i < regions.length; i++) if (regions[i][0] < regions[i - 1][1]) throw Error('Overlapping ZIP entries');
  const fileNames = new Set([...entries.keys()].map(k => k.toLowerCase()));
  for (const name of fileNames) { const parts = name.split('/'); parts.pop(); while (parts.length) { if (fileNames.has(parts.join('/'))) throw Error('File/directory path collision'); parts.pop(); } }
  return { sha256: sha256(bytes), size: bytes.length, entries };
}
async function readVsixBytes(file, { expectedPath } = {}) {
  if (!/\.vsix$/i.test(file)) throw Error('Expected a local .vsix file');
  if (expectedPath !== undefined && (typeof expectedPath !== 'string' || !path.isAbsolute(expectedPath) || path.resolve(expectedPath) !== expectedPath)) throw Error('Invalid canonical VSIX path constraint');
  const requested = path.resolve(file);
  if (!(await fs.lstat(requested)).isFile()) throw Error('Expected a regular VSIX file, not a link or special file');
  const canonical = await fs.realpath(requested);
  if (expectedPath !== undefined && canonical !== expectedPath) throw Error('VSIX canonical source changed before descriptor read');
  const handle = await fs.open(canonical, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const stat = await handle.stat(), selected = await fs.lstat(canonical);
    if (!stat.isFile() || stat.size > LIMITS.archive) throw Error('Expected regular VSIX within 32 MiB');
    // O_NOFOLLOW covers the leaf only. Bind the opened descriptor to the
    // selected canonical path before reading, including intermediate parents.
    if (!selected.isFile() || selected.dev !== stat.dev || selected.ino !== stat.ino || await fs.realpath(canonical) !== canonical) throw Error('VSIX canonical source changed before descriptor read');
    const bytes = Buffer.alloc(stat.size + 1);
    let offset = 0;
    while (offset < bytes.length) { const { bytesRead } = await handle.read(bytes, offset, bytes.length - offset, offset); if (!bytesRead) break; offset += bytesRead; }
    const after = await handle.stat(), current = await fs.lstat(canonical);
    if (offset !== stat.size || after.size !== stat.size || after.mtimeMs !== stat.mtimeMs || after.ctimeMs !== stat.ctimeMs ||
        !current.isFile() || current.dev !== stat.dev || current.ino !== stat.ino || current.size !== after.size || current.mtimeMs !== after.mtimeMs || current.ctimeMs !== after.ctimeMs ||
        await fs.realpath(canonical) !== canonical) throw Error('VSIX changed while reading');
    return bytes.subarray(0, offset);
  } finally { await handle.close(); }
}
async function readVsix(file) { return readZip(await readVsixBytes(file)); }
module.exports = { readVsixBytes, LIMITS, sha256, crc32, safePath, readZip, readVsix };
