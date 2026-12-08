'use strict';
// Deliberately narrow XML data parser. No DTDs, entities, resolvers or execution.
function xmlIdentity(source) {
  if (Buffer.byteLength(source) > 256 * 1024) throw Error('VSIX metadata exceeds limit');
  if (/<!DOCTYPE|<!ENTITY/i.test(source)) throw Error('DTD/entities are forbidden in VSIX metadata');
  const decode = value => value.replace(/&([^;]+);/g, (_, entity) => {
    const named = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'" };
    if (Object.hasOwn(named, entity)) return named[entity];
    if (!/^#(?:[0-9]+|x[0-9a-f]+)$/i.test(entity)) throw Error('Unsupported XML entity');
    const n = entity[1].toLowerCase() === 'x' ? parseInt(entity.slice(2), 16) : Number(entity.slice(1));
    if (!Number.isInteger(n) || n < 32 || n > 0x10ffff || (n >= 0xd800 && n <= 0xdfff)) throw Error('Invalid XML character');
    return String.fromCodePoint(n);
  });
  const stack = [], identities = []; let at = 0, tags = 0, roots = 0;
  while (at < source.length) {
    const next = source.indexOf('<', at);
    const content = source.slice(at, next < 0 ? source.length : next);
    if ((!stack.length && content.trim()) || /&(?!amp;|lt;|gt;|quot;|apos;|#\d+;|#x[0-9a-f]+;)/i.test(content)) throw Error('Invalid XML text');
    if (next < 0) break;
    if (source.startsWith('<!--', next)) { const end = source.indexOf('-->', next + 4); if (end < 0 || source.slice(next + 4, end).includes('--')) throw Error('Invalid XML comment'); at = end + 3; continue; }
    if (source.startsWith('<?xml', next) && roots === 0) { const end = source.indexOf('?>', next); if (end < 0 || /encoding\s*=\s*['"](?!utf-8['"])/i.test(source.slice(next, end))) throw Error('Unsupported XML declaration'); at = end + 2; continue; }
    if (source.startsWith('<![CDATA[', next) && stack.length) { const end = source.indexOf(']]>', next); if (end < 0) throw Error('Invalid XML CDATA'); at = end + 3; continue; }
    const match = /^<(\/?)([A-Za-z_][\w.:-]*)((?:\s+[A-Za-z_][\w.:-]*\s*=\s*(?:"[^"<]*"|'[^'<]*'))*)\s*(\/?)>/.exec(source.slice(next));
    if (!match || ++tags > 10000) throw Error('Unsupported/malformed VSIX XML');
    const [, closing, name, attrs, self] = match, local = name.split(':').pop();
    if (closing) { if (attrs.trim() || self || stack.pop() !== name) throw Error('Unbalanced VSIX XML'); }
    else {
      if (!stack.length && (++roots !== 1 || local !== 'PackageManifest')) throw Error('Expected one PackageManifest root');
      const values = Object.create(null);
      const re = /([A-Za-z_][\w.:-]*)\s*=\s*(?:"([^"<]*)"|'([^'<]*)')/g;
      for (const a of attrs.matchAll(re)) { if (Object.hasOwn(values, a[1])) throw Error('Duplicate XML attribute'); values[a[1]] = decode(a[2] ?? a[3]); }
      if (local === 'Identity') {
        if (stack.map(x => x.split(':').pop()).join('/') !== 'PackageManifest/Metadata') throw Error('Identity outside VSIX Metadata');
        identities.push({ publisher: values.Publisher, name: values.Id, version: values.Version, targetPlatform: values.TargetPlatform || null, line: source.slice(0, next).split('\n').length });
      }
      if (!self) { stack.push(name); if (stack.length > 64) throw Error('VSIX XML nesting exceeds limit'); }
    }
    at = next + match[0].length;
  }
  if (stack.length || roots !== 1 || identities.length !== 1) throw Error('Expected exactly one VSIX Identity');
  const identity = identities[0];
  if (![identity.publisher, identity.name, identity.version].every(x => typeof x === 'string' && x)) throw Error('Incomplete VSIX Identity');
  return identity;
}
function inspectMetadata(archive, manifest) {
  const entry = archive.entries.get('extension.vsixmanifest');
  if (!entry) return { status: 'missing', identity: null, limitation: 'extension.vsixmanifest is absent; package.json identity alone was checked.' };
  const source = new TextDecoder('utf-8', { fatal: true }).decode(entry.data);
  const identity = xmlIdentity(source);
  if (`${identity.publisher}.${identity.name}`.toLowerCase() !== manifest.identity || identity.version !== manifest.value.version) throw Error('Conflicting VSIX XML/package.json identity or version');
  return { status: 'consistent-declaration', identity, file: entry.path, sha256: entry.sha256, line: identity.line, signature: 'not-verified', limitation: 'Consistent metadata is not publisher authentication or signature verification.' };
}
module.exports = { xmlIdentity, inspectMetadata };
