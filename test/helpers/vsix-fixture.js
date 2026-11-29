'use strict';
const zlib = require('node:zlib');
const { crc32 } = require('../../examples/vsix-review/archive');
// Synthetic ZIP builder, deliberately not used for reading target archives.
function zip(files, { deflate = false } = {}) {
  const local = [], central = []; let offset = 0;
  for (const [name, value] of Object.entries(files)) {
    const data = Buffer.isBuffer(value) || typeof value === 'string' ? Buffer.from(value) : Buffer.from(value.data);
    const mode = value.mode || 0o100644, packed = deflate ? zlib.deflateRawSync(data) : data;
    const n = Buffer.from(name), crc = crc32(data), h = Buffer.alloc(30), c = Buffer.alloc(46);
    h.writeUInt32LE(0x04034b50); h.writeUInt16LE(20, 4); h.writeUInt16LE(0x800, 6); h.writeUInt16LE(deflate ? 8 : 0, 8); h.writeUInt32LE(crc, 14); h.writeUInt32LE(packed.length, 18); h.writeUInt32LE(data.length, 22); h.writeUInt16LE(n.length, 26);
    c.writeUInt32LE(0x02014b50); c.writeUInt16LE(0x314, 4); c.writeUInt16LE(20, 6); c.writeUInt16LE(0x800, 8); c.writeUInt16LE(deflate ? 8 : 0, 10); c.writeUInt32LE(crc, 16); c.writeUInt32LE(packed.length, 20); c.writeUInt32LE(data.length, 24); c.writeUInt16LE(n.length, 28); c.writeUInt32LE((mode << 16) >>> 0, 38); c.writeUInt32LE(offset, 42);
    local.push(h, n, packed); central.push(c, n); offset += h.length + n.length + packed.length;
  }
  const directory = Buffer.concat(central), end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50); end.writeUInt16LE(local.length / 3, 8); end.writeUInt16LE(local.length / 3, 10); end.writeUInt32LE(directory.length, 12); end.writeUInt32LE(offset, 16);
  return Buffer.concat([...local, directory, end]);
}
function envelope(manifest) {
  const { publisher, name, version } = manifest;
  return {
    'extension.vsixmanifest': `<?xml version="1.0" encoding="utf-8"?>
<PackageManifest Version="2.0.0" xmlns="http://schemas.microsoft.com/developer/vsx-schema/2011">
  <Metadata><Identity Language="en-US" Id="${name}" Version="${version}" Publisher="${publisher}"/><DisplayName>Synthetic fixture</DisplayName><Description xml:space="preserve">Inert local test data</Description></Metadata>
  <Installation><InstallationTarget Id="Microsoft.VisualStudio.Code"/></Installation>
  <Dependencies/><Assets><Asset Type="Microsoft.VisualStudio.Code.Manifest" Path="extension/package.json" Addressable="true"/></Assets>
</PackageManifest>
`,
    '[Content_Types].xml': '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="json" ContentType="application/json"/><Default Extension="vsixmanifest" ContentType="text/xml"/></Types>'
  };
}
function fixtures() {
  const base = { publisher: 'pkgxray-demo', name: 'quiet-colors', version: '1.0.0', displayName: 'Quiet Colors (synthetic)', engines: { vscode: '^1.85.0' }, contributes: { themes: [{ label: 'Quiet', uiTheme: 'vs-dark', path: './themes/quiet.json' }] } };
  const files = { ...envelope(base), 'extension/package.json': JSON.stringify(base, null, 2) + '\n', 'extension/README.md': '# Quiet Colors\nSynthetic offline fixture.\n', 'extension/themes/quiet.json': '{ "colors": { "editor.background": "#181818" } }\n' };
  const benign = { ...files, ...envelope({ ...base, version: '1.0.1' }), 'extension/package.json': JSON.stringify({ ...base, version: '1.0.1' }, null, 2) + '\n', 'extension/README.md': '# Quiet Colors\nSynthetic offline fixture. Improved theme description.\n', 'extension/themes/quiet.json': '{ "colors": { "editor.background": "#202020" } }\n' };
  const synthetic = { ...benign, ...envelope({ ...base, version: '1.1.0' }), 'extension/package.json': JSON.stringify({ ...base, version: '1.1.0', main: './dist/activate.js', activationEvents: ['onStartupFinished'] }, null, 2) + '\n', 'extension/dist/activate.js': '// Inert synthetic review fixture. Never loaded by this demo.\nexports.activate = function activate() {\n  return undefined;\n};\n' };
  return { old: zip(files), benign: zip(benign, { deflate: true }), synthetic: zip(synthetic, { deflate: true }) };
}
module.exports = { zip, fixtures, envelope };
