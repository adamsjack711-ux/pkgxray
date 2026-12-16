'use strict';
// Fixed inert USTAR data. No compiler, filesystem traversal or target execution.
function cargoNamespaceFixture() {
  const prefix = 'sample-1.2.3', marker = 'inert-cargo-namespace-source-never-admitted-c610';
  const entries = [[prefix + '/Cargo.toml', '[package]\nname="sample"\nversion="1.2.3"\n'],
    [prefix + '/a/b/payload.rs', `// ${marker}\n`]];
  const chunks = [];
  for (const [name, text] of entries) {
    const data = Buffer.from(text), header = Buffer.alloc(512);
    header.write(name, 0, 100); header.write('0000644\0', 100); header.write('0000000\0', 108); header.write('0000000\0', 116);
    header.write(data.length.toString(8).padStart(11, '0') + '\0', 124); header.write('00000000000\0', 136);
    header.fill(32, 148, 156); header[156] = 48; header.write('ustar\0', 257); header.write('00', 263);
    let checksum = 0; for (const byte of header) checksum += byte;
    header.write(checksum.toString(8).padStart(6, '0') + '\0 ', 148);
    chunks.push(header, data, Buffer.alloc((512 - data.length % 512) % 512));
  }
  const bytes = require('node:zlib').gzipSync(Buffer.concat([...chunks, Buffer.alloc(1024)]));
  const dependency = { ecosystem: 'crates.io', name: 'sample', version: '1.2.3', source: 'registry+https://github.com/rust-lang/crates.io-index',
    checksum: require('node:crypto').createHash('sha256').update(bytes).digest('hex'), manifest: 'Cargo.lock' };
  return { bytes, dependency, marker, maxEntries: 3, explicitEntries: 2, materializedEntries: 4 };
}
module.exports = { cargoNamespaceFixture };
