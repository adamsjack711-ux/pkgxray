'use strict';
// Trusted maintainer harness only. Never resolves or executes archive content.
const fs = require('node:fs/promises');
const { constants } = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const zlib = require('node:zlib');
const { crc32 } = require('../src/vsix/archive');

const LIMITS = Object.freeze({
  archiveBytes: 32 * 1024 * 1024, expandedBytes: 64 * 1024 * 1024,
  fileBytes: 8 * 1024 * 1024, totalBytes: 32 * 1024 * 1024,
  entries: 2000, pathBytes: 1024, pathDepth: 32, namespaceEntries: 16000
});
const hash = bytes => crypto.createHash('sha256').update(bytes).digest('hex');
function fail(code) { throw Object.assign(new Error(code), { code }); }
function left(deadline) { if (Date.now() >= deadline) fail('retained-deadline'); }
function caps(input = {}) {
  if (!input || typeof input !== 'object' || Array.isArray(input) ||
      Object.keys(input).some(key => !Object.hasOwn(LIMITS, key))) fail('retained-limits');
  const out = { ...LIMITS };
  for (const [key, value] of Object.entries(input)) {
    if (!Number.isSafeInteger(value) || value < 1 || value > LIMITS[key]) fail('retained-limits');
    out[key] = value;
  }
  return out;
}
function portable(value) {
  if (typeof value !== 'string' || !value || Buffer.byteLength(value) > LIMITS.pathBytes) return false;
  return value.split('/').every(segment => segment && segment !== '.' && segment !== '..' &&
    segment.length <= 255 && /^[A-Za-z0-9_.@-]+$/.test(segment) && !segment.endsWith('.') &&
    !/^(?:con|prn|aux|nul|com[0-9]|lpt[0-9])(?:\.|$)/i.test(segment));
}
function octal(bytes, blankZero = false) {
  // Buffer's ASCII decoder masks high bits; validate raw bytes first.
  if (bytes.some(byte => byte > 127)) fail('retained-tar-number');
  const value = bytes.toString('ascii');
  if (blankZero && /^[\x00 ]+$/.test(value)) return 0;
  if (!/^[\x00 ]*[0-7]+[\x00 ]*$/.test(value)) fail('retained-tar-number');
  const number = parseInt(value.replace(/[\x00 ]/g, ''), 8);
  if (!Number.isSafeInteger(number)) fail('retained-tar-number');
  return number;
}
function field(bytes) {
  const end = bytes.indexOf(0), part = end < 0 ? bytes : bytes.subarray(0, end);
  if (end >= 0 && bytes.subarray(end).some(byte => byte !== 0)) fail('retained-tar-name');
  if (part.some(byte => byte < 32 || byte > 126)) fail('retained-tar-name');
  return part.toString('ascii');
}
function parseArchive(bytes, expectedSha256, { limits = {}, deadline = Date.now() + 15000 } = {}) {
  const limit = caps(limits);
  left(deadline);
  if (!Buffer.isBuffer(bytes) || bytes.length > limit.archiveBytes || bytes.length < 18 ||
      typeof expectedSha256 !== 'string' || !/^[a-f0-9]{64}$/.test(expectedSha256) ||
      hash(bytes) !== expectedSha256) fail('retained-archive-pin');
  // Exactly one gzip member; optional header fields and trailing members abstain.
  if (bytes[0] !== 31 || bytes[1] !== 139 || bytes[2] !== 8 || bytes[3] !== 0) fail('retained-gzip-header');
  let inflated;
  try { inflated = zlib.inflateRawSync(bytes.subarray(10), { maxOutputLength: limit.expandedBytes, info: true }); }
  catch { fail('retained-expanded-or-deflate'); }
  const raw = inflated.buffer, end = 10 + inflated.engine.bytesWritten;
  left(deadline);
  if (end + 8 !== bytes.length || bytes.readUInt32LE(end) !== crc32(raw) ||
      bytes.readUInt32LE(end + 4) !== raw.length) fail('retained-gzip-footer');
  if (raw.length % 512 !== 0) fail('retained-tar-size');

  const files = [], seen = new Set(), spellings = new Map();
  let offset = 0, total = 0, count = 0, ended = false;
  while (offset + 512 <= raw.length) {
    left(deadline);
    const header = raw.subarray(offset, offset + 512);
    if (header.every(byte => byte === 0)) {
      if (offset + 1024 > raw.length || raw.subarray(offset).some(byte => byte !== 0)) fail('retained-tar-end');
      ended = true;
      break;
    }
    if (++count > limit.entries) fail('retained-entry-cap');
    if (header.subarray(257, 265).toString('hex') !== '7573746172003030') fail('retained-tar-format');
    let checksum = 0;
    for (let index = 0; index < 512; index++) checksum += index >= 148 && index < 156 ? 32 : header[index];
    if (checksum !== octal(header.subarray(148, 156))) fail('retained-tar-checksum');
    const mode = octal(header.subarray(100, 108)), size = octal(header.subarray(124, 136));
    octal(header.subarray(108, 116), true);
    octal(header.subarray(116, 124), true);
    octal(header.subarray(136, 148));
    if (mode & ~0o777) fail('retained-tar-mode');
    // Regular USTAR files only; no directory/link/extension special cases.
    if (![0, 48].includes(header[156]) || header.subarray(157, 257).some(byte => byte !== 0)) fail('retained-tar-type');
    const prefix = field(header.subarray(345, 500)), name = field(header.subarray(0, 100));
    const full = (prefix ? prefix + '/' : '') + name;
    if (!full.startsWith('package/')) fail('retained-tar-path');
    const relative = full.slice(8), key = relative.toLowerCase();
    if (!portable(relative) || Buffer.byteLength(relative) > limit.pathBytes) fail('retained-tar-path');
    if (seen.has(key)) fail('retained-tar-duplicate');
    const parts = relative.split('/');
    if (parts.length > limit.pathDepth || spellings.size + parts.length > limit.namespaceEntries) fail('retained-path-namespace-cap');
    for (let length = 1; length <= parts.length; length++) {
      const spelling = parts.slice(0, length).join('/'), folded = spelling.toLowerCase();
      if (spellings.has(folded) && spellings.get(folded) !== spelling) fail('retained-tar-alias');
      spellings.set(folded, spelling);
      if (length < parts.length && seen.has(folded)) fail('retained-tar-parent');
    }
    if ([...seen].some(existing => existing.startsWith(key + '/'))) fail('retained-tar-parent');
    seen.add(key);
    if (size > limit.fileBytes || (total += size) > limit.totalBytes) fail('retained-file-cap');
    const dataEnd = offset + 512 + size, paddedEnd = offset + 512 + Math.ceil(size / 512) * 512;
    if (dataEnd > raw.length || paddedEnd > raw.length) fail('retained-tar-size');
    if (raw.subarray(dataEnd, paddedEnd).some(byte => byte !== 0)) fail('retained-tar-padding');
    const content = raw.subarray(offset + 512, dataEnd);
    files.push({ path: relative, bytes: content, sha256: hash(content) });
    offset = paddedEnd;
  }
  if (!ended || !files.length) fail('retained-tar-end');
  return { files, directories: [], archiveSHA256: expectedSha256, archiveBytes: bytes.length,
    expandedBytes: raw.length, totalFileBytes: total };
}
function same(a, b) { return ['dev', 'ino', 'size', 'mtimeMs', 'ctimeMs', 'mode', 'nlink'].every(key => a[key] === b[key]); }
async function privateDir(directory) {
  if (typeof directory !== 'string' || !path.isAbsolute(directory) || path.normalize(directory) !== directory ||
      await fs.realpath(directory) !== directory) fail('retained-private-path');
  const stat = await fs.lstat(directory);
  if (!stat.isDirectory() || (stat.mode & 0o777) !== 0o700 || stat.uid !== process.getuid()) fail('retained-private-path');
}
async function readRegular(file, cap, deadline, { root, privateFile = false } = {}) {
  left(deadline);
  if (typeof file !== 'string' || !path.isAbsolute(file) || path.normalize(file) !== file ||
      await fs.realpath(file) !== file) fail('retained-input-path');
  if (root && (!file.startsWith(root + path.sep) || await fs.realpath(root) !== root)) fail('retained-source-path');
  if (privateFile) await privateDir(path.dirname(file));
  const named = await fs.lstat(file);
  if (!named.isFile() || named.nlink !== 1 || named.size > cap ||
      (privateFile && ((named.mode & 0o777) !== 0o600 || named.uid !== process.getuid()))) fail('retained-input-file');
  const handle = await fs.open(file, constants.O_RDONLY | (constants.O_NOFOLLOW || 0) | (constants.O_NONBLOCK || 0));
  try {
    const before = await handle.stat();
    if (!same(named, before) || !before.isFile() || before.nlink !== 1) fail('retained-input-changed');
    const bytes = Buffer.alloc(before.size + 1);
    let offset = 0;
    while (offset < bytes.length) {
      left(deadline);
      const result = await handle.read(bytes, offset, Math.min(65536, bytes.length - offset), offset);
      if (!result.bytesRead) break;
      offset += result.bytesRead;
    }
    const after = await handle.stat(), visible = await fs.lstat(file);
    if (offset !== before.size || !same(before, after) || !same(after, visible) ||
        await fs.realpath(file) !== file) fail('retained-input-changed');
    left(deadline);
    return { bytes: bytes.subarray(0, offset), identity: after };
  } finally { await handle.close(); }
}
async function exclusive(file, bytes, deadline) {
  left(deadline);
  await privateDir(path.dirname(file));
  let handle;
  try { handle = await fs.open(file, 'wx+', 0o600); } catch { fail('retained-output'); }
  let created, sealed, error;
  try {
    created = await handle.stat();
    await handle.writeFile(bytes);
    await handle.sync();
    const before = await handle.stat(), check = Buffer.alloc(bytes.length);
    let offset = 0;
    while (offset < check.length) {
      left(deadline);
      const result = await handle.read(check, offset, Math.min(65536, check.length - offset), offset);
      if (!result.bytesRead) break;
      offset += result.bytesRead;
    }
    sealed = await handle.stat();
    const visible = await fs.lstat(file);
    if (!same(before, sealed) || !same(sealed, visible) || !sealed.isFile() || sealed.nlink !== 1 ||
        (sealed.mode & 0o777) !== 0o600 || offset !== bytes.length || !check.equals(bytes) ||
        await fs.realpath(file) !== file) fail('retained-output');
  } catch (failure) { error = failure; }
  finally { try { await handle.close(); } catch (failure) { error ||= failure; } }
  if (!error) {
    try {
      const retained = await readRegular(file, bytes.length, deadline, { privateFile: true });
      if (!same(sealed, retained.identity) || !retained.bytes.equals(bytes)) fail('retained-output');
    } catch (failure) { error = failure; }
  }
  if (error) {
    let visible, uncertain = false;
    try { visible = await fs.lstat(file); } catch (failure) { if (failure.code !== 'ENOENT') uncertain = true; }
    if (!created && visible) uncertain = true;
    if (created && visible?.dev === created.dev && visible?.ino === created.ino) {
      try { await fs.unlink(file); } catch { uncertain = true; }
    }
    fail(uncertain ? 'retained-cleanup' : 'retained-output');
  }
}
async function verifySource(archive, root, tracked, deadline) {
  const snapshots = [];
  for (const entry of archive.files) {
    left(deadline);
    if (!tracked.has(entry.path)) fail('retained-untracked-member');
    const file = path.join(root, entry.path), record = await readRegular(file, LIMITS.fileBytes, deadline, { root });
    if (!record.bytes.equals(entry.bytes)) fail('retained-source-bytes');
    snapshots.push({ file, identity: record.identity, sha256: entry.sha256 });
  }
  return snapshots;
}
async function recheckSources(snapshots, root, deadline) {
  for (const source of snapshots) {
    const record = await readRegular(source.file, LIMITS.fileBytes, deadline, { root });
    if (!same(source.identity, record.identity) || hash(record.bytes) !== source.sha256) fail('retained-source-changed');
  }
}
async function boundedBuildId(root, tracked, deadline) {
  const files = ['package.json'];
  let visited = 0, total = 0;
  async function walk(relative) {
    left(deadline);
    if (relative.split('/').length > LIMITS.pathDepth) fail('retained-source-cap');
    const directory = path.join(root, relative), stat = await fs.lstat(directory);
    if (!stat.isDirectory() || await fs.realpath(directory) !== directory) fail('retained-source-path');
    const entries = await fs.opendir(directory);
    for await (const entry of entries) {
      left(deadline);
      if (++visited > 4000) fail('retained-source-cap');
      const name = relative + '/' + entry.name;
      if (!portable(name)) fail('retained-source-path');
      if (entry.isDirectory()) await walk(name);
      else if (entry.isFile()) files.push(name);
      else fail('retained-source-path');
    }
  }
  await walk('src');
  await walk('bin');
  let compose = false;
  try { await fs.lstat(path.join(root, 'components/compose')); compose = true; }
  catch (error) { if (error.code !== 'ENOENT') throw error; }
  if (compose) {
    await walk('components/compose/src');
    await walk('components/compose/bin');
    files.push('components/compose/package.json', 'components/compose/LICENSE');
  }
  const digest = crypto.createHash('sha256');
  for (const file of files.sort()) {
    if (!tracked.has(file)) fail('retained-source-untracked-runtime');
    const record = await readRegular(path.join(root, file), LIMITS.fileBytes, deadline, { root });
    if ((total += record.bytes.length) > LIMITS.expandedBytes) fail('retained-source-cap');
    digest.update(`${file}\0${record.bytes.length}\0`);
    digest.update(record.bytes);
  }
  left(deadline);
  return digest.digest('hex');
}
async function materialize(archive, destination, deadline) {
  left(deadline);
  await fs.mkdir(destination, { mode: 0o700 });
  for (const entry of archive.files) {
    const target = path.join(destination, entry.path);
    await fs.mkdir(path.dirname(target), { recursive: true, mode: 0o700 });
    await exclusive(target, entry.bytes, deadline);
  }
  return destination;
}
module.exports = { LIMITS, sameIdentity: same, parseArchive, portable, hash, left, fail,
  privateDir, readRegular, exclusive, verifySource, recheckSources, boundedBuildId, materialize };
