'use strict';
const path = require('node:path').posix;
const { safePath } = require('./archive');
function executableSurfaces(m) {
  const c = m.value.contributes || {}, surfaces = [];
  const add = (field, target, type = 'entry') => { if (target !== undefined) surfaces.push({ field, target, type }); };
  add('main', m.value.main); add('browser', m.value.browser);
  for (const [i, d] of (Array.isArray(c.debuggers) ? c.debuggers : []).entries()) {
    for (const platform of ['', 'windows', 'linux', 'osx']) {
      const value = platform ? d?.[platform] : d;
      if (value && typeof value === 'object') for (const key of ['program', 'runtime']) add(`contributes.debuggers[${i}]${platform ? '.' + platform : ''}.${key}`, value[key], key === 'runtime' ? 'runtime' : 'entry');
    }
  }
  for (const [i, value] of (Array.isArray(c.typescriptServerPlugins) ? c.typescriptServerPlugins : []).entries()) add(`contributes.typescriptServerPlugins[${i}].name`, value?.name, 'module');
  return surfaces;
}
function implicitActivation(m) {
  const c = m.value.contributes || {}, events = [];
  const add = (prefix, values, key) => { for (const v of Array.isArray(values) ? values : []) if (v && typeof v[key] === 'string') events.push(`${prefix}:${v[key]}`); };
  add('onCommand', c.commands, 'command'); add('onLanguage', c.languages, 'id'); add('onCustomEditor', c.customEditors, 'viewType'); add('onAuthenticationRequest', c.authentication, 'id');
  for (const values of c.views && typeof c.views === 'object' ? Object.values(c.views) : []) add('onView', values, 'id');
  add('onTaskType', c.taskDefinitions, 'type');
  return { events: [...new Set(events)].sort(), basis: 'Potential implicit activation: commands/languages/views/custom editors/authentication on VS Code >=1.74; task definitions >=1.76. Host/engine compatibility is not evaluated.' };
}
function resolveEntry(archive, declared, base = 'extension', depth = 0) {
  if (depth > 8) return { resolved: null, reason: 'Entry resolution depth budget exceeded' };
  if (typeof declared !== 'string' || !declared) return { resolved: null, reason: 'No literal local entry point' };
  let target;
  try {
    const relative = declared.replace(/^\.\//, '');
    if (relative.startsWith('../') && base !== 'extension') { target = path.normalize(path.join(base, relative)); if (!target.startsWith('extension/')) throw Error('outside extension'); safePath(target); }
    else { safePath(relative); target = `${base}/${relative}`; }
  } catch { return { resolved: null, reason: 'Unsafe, external or substituted path; not resolved' }; }
  for (const file of [target, ...['.js', '.cjs', '.mjs', '.json', '.node', '/index.js', '/index.cjs', '/index.mjs'].map(suffix => target + suffix)]) if (archive.entries.has(file)) return { resolved: file, reason: 'Static literal candidate; host resolver was not run' };
  const pkg = archive.entries.get(`${target}/package.json`);
  if (pkg && pkg.size <= 65536) {
    try { const data = JSON.parse(pkg.data.toString('utf8')); if (typeof data.main === 'string' && !data.main.includes('..')) return resolveEntry(archive, data.main, target, depth + 1); } catch { /* unresolved */ }
  }
  return { resolved: null, reason: 'No supported local candidate; external module resolution was not attempted' };
}
module.exports = { executableSurfaces, implicitActivation, resolveEntry };
