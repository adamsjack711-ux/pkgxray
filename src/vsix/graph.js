'use strict';
const acorn = require('../../src/vendor/acorn/acorn');
const path = require('node:path').posix;
const { resolveEntry } = require('./surfaces');
function importInventory(archive, files) {
  const edges = [], gaps = []; let nodes = 0;
  for (const file of files.filter(x => /\.[cm]?js$/i.test(x)).slice(0, 100)) {
    const entry = archive.entries.get(file); if (!entry || entry.size > 256 * 1024) continue;
    let tree;
    try { tree = acorn.parse(entry.data.toString('utf8'), { ecmaVersion: 'latest', sourceType: 'module', locations: true, allowReturnOutsideFunction: true }); }
    catch { gaps.push({ file, reason: 'JavaScript module parse failed; import inventory incomplete' }); continue; }
    const pending = [tree];
    while (pending.length) {
      const node = pending.pop();
      if (++nodes > 100000) { gaps.push({ file, reason: 'Import AST budget exceeded' }); return { edges, gaps, complete: false }; }
      let source, isLoad = false;
      if (['ImportDeclaration', 'ExportNamedDeclaration', 'ExportAllDeclaration'].includes(node.type) && node.source) { source = node.source; isLoad = true; }
      else if (node.type === 'ImportExpression') { source = node.source; isLoad = true; }
      else if (node.type === 'CallExpression' && node.callee?.type === 'Identifier' && node.callee.name === 'require') { source = node.arguments[0]; isLoad = true; }
      if (isLoad) {
        if (source?.type !== 'Literal' || typeof source.value !== 'string') gaps.push({ file, line: node.loc.start.line, reason: 'Computed import/require target; not resolved' });
        else {
          const target = source.value, local = target.startsWith('.');
          const resolution = local ? resolveEntry(archive, target, path.dirname(file)) : { resolved: null, reason: 'External/builtin module; no dependency resolution' };
          edges.push({ file, line: node.loc.start.line, target, ...resolution });
          if (local && !resolution.resolved) gaps.push({ file, line: node.loc.start.line, reason: `Unresolved local import: ${target}` });
        }
      }
      for (const value of Object.values(node)) {
        if (value && typeof value === 'object' && typeof value.type === 'string') pending.push(value);
        else if (Array.isArray(value)) for (const item of value) if (item && typeof item.type === 'string') pending.push(item);
      }
    }
  }
  for (const file of files.filter(x => /\.(?:jsx|[cm]?ts|tsx)$/i.test(x))) gaps.push({ file, reason: 'TS/JSX import inventory unsupported; existing static scanner coverage is reported separately' });
  return { edges, gaps, complete: gaps.length === 0 };
}
module.exports = { importInventory };
