"use strict";
const zlib = require("node:zlib");
const crypto = require("node:crypto");
const { crc32 } = require("../../src/wheel");
// Inert ZIP32 bytes, never an executable fixture.
function zip(entries) {
  let offset = 0;
  const locals = [], central = [];
  for (const entry of entries) {
    const name = Buffer.from(entry.name), data = Buffer.from(entry.content || "");
    const method = entry.method ?? 8, flags = entry.flags ?? 0x800;
    const packed = method === 0 ? data : zlib.deflateRawSync(data);
    const crc = entry.crc ?? crc32(data), size = entry.size ?? data.length;
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50); local.writeUInt16LE(20, 4);
    local.writeUInt16LE(flags, 6); local.writeUInt16LE(method, 8);
    if (!(flags & 8)) { local.writeUInt32LE(crc, 14); local.writeUInt32LE(packed.length, 18); local.writeUInt32LE(size, 22); }
    local.writeUInt16LE(name.length, 26);
    const descriptor = Buffer.alloc(flags & 8 ? 16 : 0);
    if (descriptor.length) { descriptor.writeUInt32LE(0x08074b50); descriptor.writeUInt32LE(crc, 4); descriptor.writeUInt32LE(packed.length, 8); descriptor.writeUInt32LE(size, 12); }
    const record = Buffer.alloc(46);
    record.writeUInt32LE(0x02014b50); record.writeUInt16LE(0x0314, 4); record.writeUInt16LE(20, 6);
    record.writeUInt16LE(flags, 8); record.writeUInt16LE(method, 10); record.writeUInt32LE(crc, 16);
    record.writeUInt32LE(packed.length, 20); record.writeUInt32LE(size, 24); record.writeUInt16LE(name.length, 28);
    record.writeUInt32LE(((entry.mode ?? 0o100644) << 16) >>> 0, 38); record.writeUInt32LE(offset, 42);
    central.push(record, name); locals.push(local, name, packed, descriptor);
    offset += local.length + name.length + packed.length + descriptor.length;
  }
  const directory = Buffer.concat(central), end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50); end.writeUInt16LE(entries.length, 8); end.writeUInt16LE(entries.length, 10);
  end.writeUInt32LE(directory.length, 12); end.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, directory, end]);
}
function wheel(extra = [], name = "wheel_demo", version = "1.0.0") {
  const entries = [
    { name: `${name}-${version}.dist-info/METADATA`, content: `Metadata-Version: 2.1\nName: ${name}\nVersion: ${version}\n\nExample description\n` },
    { name: `${name}-${version}.dist-info/WHEEL`, content: "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n" },
    ...extra
  ];
  return recordedZip(entries, `${name}-${version}.dist-info/RECORD`);
}
function recordedZip(entries, recordPath) {
  const csv = value => /[",\r\n]/.test(value) ? '"' + value.replaceAll('"', '""') + '"' : value;
  const record = entries.map(e => {
    const bytes = Buffer.from(e.content || "");
    return `${csv(e.name)},sha256=${crypto.createHash("sha256").update(bytes).digest("base64url")},${bytes.length}`;
  }).concat(`${recordPath},,`).join("\n") + "\n";
  return zip([...entries, {name:recordPath, content:record}]);
}

module.exports = { zip, wheel, recordedZip };
