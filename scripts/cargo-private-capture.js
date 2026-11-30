"use strict";

// Private validation data only. These checks detect observed path changes; they
// are not an atomic filesystem sandbox against a concurrent same-user attacker.
const fs = require("node:fs/promises");
const { constants: C } = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");
const sha = bytes => crypto.createHash("sha256").update(bytes).digest("hex");
const INDEX_LIMIT = 2 * 1024 * 1024, ARCHIVE_LIMIT = 8 * 1024 * 1024, MANIFEST_LIMIT = 32 * 1024;
const ORIGINAL_ARCHIVE_PINS = Object.freeze({
  itoa: "d75a2a4b1b190afb6f5425f10f6a8f959d2ea0b9c2b1d79553551850539e4674",
  ryu: "6ea1a2d0a644769cc99faa24c3ad26b379b786fe7c36fd3c546254801650e6dd",
  memchr: "78ca9ab1a0babb1e7d5695e3530886289c18cf2f87ec19a575a0abdce112e3a3",
  "unicode-ident": "a210d160f08b701c8721ba1c726c11662f877ea6b7094007e1ca9a1041945034",
  "cfg-if": "baf1de4339761588bc0619e3cbc0120ee582ebb74b53b4efbf79117bd2da40fd"
});
function checkPins(controls, pins) {
  if (Object.keys(pins).length !== controls.length || controls.some(row => !/^[a-f0-9]{64}$/.test(pins[row.name] || ""))) throw new Error("Invalid fixed archive pins");
}
const same = (a, b) => a.dev === b.dev && a.ino === b.ino;
const stable = (a, b) => same(a, b) && a.size === b.size && a.mtimeMs === b.mtimeMs && a.ctimeMs === b.ctimeMs;
function privateMode(stat, mode) {
  if ((stat.mode & 0o777) !== mode || (typeof process.getuid === "function" && stat.uid !== process.getuid())) throw new Error("Nonprivate capture path");
}
async function rootAt(directory, create) {
  const requested = path.resolve(directory), parent = path.dirname(requested);
  if (await fs.realpath(parent) !== parent) throw new Error("Noncanonical capture parent");
  if (create) await fs.mkdir(requested, { mode: 0o700 }); // No recursive creation or existing-directory reuse.
  const baseline = await fs.lstat(requested);
  privateMode(baseline, 0o700);
  if (!baseline.isDirectory() || baseline.isSymbolicLink() || await fs.realpath(requested) !== requested) throw new Error("Invalid capture directory");
  return { path: requested, baseline };
}
async function checkRoot(root) {
  const current = await fs.lstat(root.path);
  privateMode(current, 0o700);
  if (!current.isDirectory() || !same(current, root.baseline) || await fs.realpath(root.path) !== root.path) throw new Error("Capture directory changed");
}
async function readStable(file, maxBytes, root, privateFile = true) {
  if (root) await checkRoot(root);
  const expected = path.resolve(file), before = await fs.lstat(expected);
  if (privateFile) privateMode(before, 0o600);
  if (!before.isFile() || before.nlink !== 1 || before.size < 1 || before.size > maxBytes || await fs.realpath(expected) !== expected) throw new Error("Invalid bounded capture file");
  const fd = await fs.open(expected, C.O_RDONLY | C.O_NOFOLLOW | C.O_NONBLOCK);
  try {
    const opened = await fd.stat();
    if (!stable(before, opened) || opened.nlink !== 1 || !opened.isFile()) throw new Error("Capture file changed before read");
    if (!stable(opened, await fs.lstat(expected)) || await fs.realpath(expected) !== expected) throw new Error("Capture path changed before read");
    if (root) await checkRoot(root);
    // Explicit fixed allocation and bounded reads, including an overflow probe.
    const bytes = Buffer.alloc(before.size), extra = Buffer.alloc(1);
    let used = 0;
    while (used < bytes.length) {
      const { bytesRead } = await fd.read(bytes, used, bytes.length - used, used);
      if (!bytesRead) throw new Error("Capture truncated");
      used += bytesRead;
    }
    if ((await fd.read(extra, 0, 1, used)).bytesRead) throw new Error("Capture grew");
    const after = await fs.lstat(expected), end = await fd.stat();
    if (!stable(before, after) || !stable(opened, end) || after.nlink !== 1 || end.nlink !== 1 || await fs.realpath(expected) !== expected) throw new Error("Capture changed during read");
    if (privateFile) privateMode(after, 0o600);
    if (root) await checkRoot(root);
    return bytes;
  } finally { await fd.close(); }
}
async function writeNew(root, name, bytes) {
  await checkRoot(root);
  if (path.basename(name) !== name) throw new Error("Invalid capture filename");
  const file = path.join(root.path, name);
  const fd = await fs.open(file, C.O_WRONLY | C.O_CREAT | C.O_EXCL | C.O_NOFOLLOW | C.O_NONBLOCK, 0o600);
  try {
    const before = await fd.stat();
    privateMode(before, 0o600);
    if (!before.isFile() || before.nlink !== 1) throw new Error("Invalid created capture file");
    await checkRoot(root);
    const visibleBefore = await fs.lstat(file);
    if (!same(before, visibleBefore) || visibleBefore.nlink !== 1 || await fs.realpath(file) !== file) throw new Error("Capture path changed before write");
    await fd.writeFile(bytes);
    await fd.sync();
    const after = await fd.stat(), visible = await fs.lstat(file);
    privateMode(visible, 0o600);
    if (!same(before, after) || !stable(after, visible) || after.size !== bytes.length || after.nlink !== 1 || visible.nlink !== 1 || await fs.realpath(file) !== file) throw new Error("Capture changed during write");
    await checkRoot(root);
  } finally { await fd.close(); }
}
const filename = (pin, type) => `${pin.name}-${pin.version}.${type}`;
const archiveUrl = pin => `https://crates.io/api/v1/crates/${pin.name}/${pin.version}/download`;
function receipt(pin) {
  return Object.fromEntries(["name", "version", "indexUrl", "indexBodySha256", "indexRecordSha256", "expectedArchiveSha256", "yankedAtObservation"].map(key => [key, pin[key]]));
}
async function createCapture(directory, controls, expectedPins = ORIGINAL_ARCHIVE_PINS) {
  checkPins(controls, expectedPins);
  const root = await rootAt(directory, true), rows = new Map(), archived = new Set();
  return {
    async index(pin, body) {
      const bytes = Buffer.from(body, "utf8");
      if (pin.expectedArchiveSha256 !== expectedPins[pin.name] || !controls.some(row => row.name === pin.name && row.version === pin.version && row.indexUrl === pin.indexUrl) || bytes.length < 1 || bytes.length > INDEX_LIMIT || sha(bytes) !== pin.indexBodySha256 || rows.has(pin.name)) throw new Error("Invalid capture receipt");
      await writeNew(root, filename(pin, "index"), bytes);
      rows.set(pin.name, receipt(pin));
    },
    async archive(pin, file) {
      if (!rows.has(pin.name) || archived.has(pin.name)) throw new Error("Unpinned archive capture");
      const bytes = await readStable(file, ARCHIVE_LIMIT, null, false);
      if (sha(bytes) !== pin.expectedArchiveSha256) throw new Error("Archive checksum mismatch");
      await writeNew(root, filename(pin, "crate"), bytes);
      archived.add(pin.name);
    },
    async finish() {
      if (rows.size !== controls.length || archived.size !== controls.length) return { complete: false, manifestSha256: null };
      for (const control of controls) {
        const row = rows.get(control.name);
        const index = await readStable(path.join(root.path, filename(control, "index")), INDEX_LIMIT, root);
        const archive = await readStable(path.join(root.path, filename(control, "crate")), ARCHIVE_LIMIT, root);
        if (sha(index) !== row.indexBodySha256 || sha(archive) !== row.expectedArchiveSha256) throw new Error("Capture changed before manifest completion");
      }
      const manifest = { schemaVersion: 1, cohortId: "cargo-public-five-v1", cohortSha256: sha(JSON.stringify(controls)),
        rows: controls.map(pin => rows.get(pin.name)) };
      const bytes = Buffer.from(JSON.stringify(manifest, null, 2) + "\n");
      await writeNew(root, "manifest.json", bytes);
      return { complete: true, manifestSha256: sha(bytes) };
    }
  };
}
async function openReplay(directory, controls, indexPin, expectedManifestSha256, expectedPins = ORIGINAL_ARCHIVE_PINS) {
  checkPins(controls, expectedPins);
  if (!/^[a-f0-9]{64}$/.test(expectedManifestSha256 || "")) throw new Error("Missing external manifest pin");
  const root = await rootAt(directory, false);
  const manifestBytes = await readStable(path.join(root.path, "manifest.json"), MANIFEST_LIMIT, root);
  if (sha(manifestBytes) !== expectedManifestSha256) throw new Error("Manifest checksum mismatch");
  const manifest = JSON.parse(manifestBytes.toString("utf8"));
  if (manifest.schemaVersion !== 1 || manifest.cohortId !== "cargo-public-five-v1" || manifest.cohortSha256 !== sha(JSON.stringify(controls)) || !Array.isArray(manifest.rows) || manifest.rows.length !== controls.length || Object.keys(manifest).sort().join() !== "cohortId,cohortSha256,rows,schemaVersion") throw new Error("Wrong capture cohort");
  const buffers = new Map(), pins = [];
  for (let i = 0; i < controls.length; i++) {
    const control = controls[i], row = manifest.rows[i];
    const index = await readStable(path.join(root.path, filename(control, "index")), INDEX_LIMIT, root);
    const text = index.toString("utf8");
    if (!Buffer.from(text).equals(index)) throw new Error("Invalid UTF-8 receipt");
    const pin = indexPin(control, text);
    if (pin.expectedArchiveSha256 !== expectedPins[pin.name]) throw new Error("Original archive pin mismatch");
    if (JSON.stringify(receipt(pin)) !== JSON.stringify(row)) throw new Error("Capture pin mismatch");
    const archive = await readStable(path.join(root.path, filename(control, "crate")), ARCHIVE_LIMIT, root);
    if (sha(archive) !== pin.expectedArchiveSha256) throw new Error("Capture archive mismatch");
    pins.push(pin); buffers.set(archiveUrl(control), archive);
  }
  // All five are verified before any scan. Scans use these retained bounded
  // buffers rather than re-opening mutable capture paths.
  return { pins, manifestSha256: sha(manifestBytes),
    async downloadFile(url, destination, options) {
      const bytes = buffers.get(String(url));
      if (!bytes || bytes.length > options.maxBytes) throw new Error("Unpinned offline download");
      // Deliberately do not call validate(): runtime URL validators may perform DNS.
      const fd = await fs.open(destination, C.O_WRONLY | C.O_CREAT | C.O_EXCL | C.O_NOFOLLOW | C.O_NONBLOCK, 0o600);
      try { await fd.writeFile(bytes); } finally { await fd.close(); }
    }
  };
}
module.exports = { ORIGINAL_ARCHIVE_PINS, createCapture, openReplay, readStable, INDEX_LIMIT, ARCHIVE_LIMIT, archiveUrl };
