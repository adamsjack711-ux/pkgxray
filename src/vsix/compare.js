'use strict';
const path = require('node:path');
const { Worker } = require('node:worker_threads');
const { readVsix, sha256 } = require('./archive');
const { fingerprint, BUILD_ID } = require('../../src/artifact');
const acorn = require('../../src/vendor/acorn/acorn');
const { inspectMetadata } = require('./metadata');
const { executableSurfaces, implicitActivation, resolveEntry: resolveSurface } = require('./surfaces');
const { lineDiff } = require('./diff');
const { importInventory } = require('./graph');
const POLICY = Object.freeze({ id: 'local-vsix-review-v2', executionChanges: 'review', incompleteChecks: 'review', installation: 'disabled', intelligence: 'offline' });
const SOURCE_LIMITS = Object.freeze({ file: 256 * 1024, total: 2 * 1024 * 1024, files: 100 });
const JS = /\.(?:[cm]?js|jsx|[cm]?ts|tsx)$/i;
const SCRIPT = /\.(?:sh|bash|zsh|ps1|bat|cmd|py|rb|pl)$/i;
// These suffixes have existing neutral-text/comment checks. They are not
// JavaScript behavioral targets and never become interpreter invocations.
const TEXT_SCRIPT = /\.(?:sh|bash|zsh|ps1|py|rb)$/i;
const NATIVE = /\.(?:exe|dll|node|so(?:\.\d+)*|dylib|wasm|a|lib|o|pyd|sys|scr)$/i;
function text(entry) { if (!entry || entry.data.includes(0)) return null; try { return new TextDecoder('utf-8', { fatal: true }).decode(entry.data); } catch { return null; } }
function classify(entry) {
  const hex = entry.data.subarray(0, 4).toString('hex');
  const magic = ['7f454c46', 'feedface', 'cefaedfe', 'feedfacf', 'cffaedfe', 'cafebabe', 'bebafeca', 'cafebabf', 'bfbafeca', '0061736d'].includes(hex) || hex.startsWith('4d5a');
  if (magic || entry.data.subarray(0, 8).toString() === '!<arch>\n' || NATIVE.test(entry.path)) return 'native';
  if (JS.test(entry.path)) return 'javascript';
  if (SCRIPT.test(entry.path) || entry.mode & 0o111 || entry.data.subarray(0, 2).toString() === '#!') return 'executable';
  return 'other';
}
function manifest(archive) {
  const entry = archive.entries.get('extension/package.json');
  if (!entry || entry.size > SOURCE_LIMITS.file) throw Error('Missing or oversized extension/package.json');
  const source = text(entry);
  if (source === null) throw Error('Manifest must be UTF-8 JSON');
  const value = JSON.parse(source);
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw Error('Invalid extension manifest');
  const ast = acorn.parseExpressionAt(source, 0, { ecmaVersion: 'latest', locations: true });
  function duplicates(node, depth = 0) {
    if (depth > 64) throw Error('Manifest nesting exceeds limit');
    if (node.type === 'ObjectExpression') { const keys = new Set(); for (const p of node.properties) { const key = p.key.value; if (keys.has(key)) throw Error('Duplicate manifest key'); keys.add(key); duplicates(p.value, depth + 1); } }
    else if (node.type === 'ArrayExpression') for (const item of node.elements) duplicates(item, depth + 1);
  }
  duplicates(ast);
  for (const k of ['publisher', 'name']) if (typeof value[k] !== 'string' || !/^[a-z0-9][a-z0-9-]{0,127}$/i.test(value[k])) throw Error(`Invalid extension ${k}`);
  if (typeof value.version !== 'string' || !/^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/.test(value.version)) throw Error('Invalid extension version');
  for (const key of ['main', 'browser']) if (value[key] !== undefined) {
    if (typeof value[key] !== 'string' || !value[key]) throw Error(`Invalid ${key} entry point`);
    const target = value[key].replace(/^\.\//, '');
    require('./archive').safePath(target);
  }
  if (value.activationEvents !== undefined && (!Array.isArray(value.activationEvents) || value.activationEvents.some(x => typeof x !== 'string'))) throw Error('Invalid activationEvents');
  if (value.contributes !== undefined && (!value.contributes || typeof value.contributes !== 'object' || Array.isArray(value.contributes))) throw Error('Invalid contributes object');
  for (const key of ['commands', 'languages', 'debuggers', 'authentication', 'customEditors', 'taskDefinitions', 'typescriptServerPlugins']) if (value.contributes?.[key] !== undefined && (!Array.isArray(value.contributes[key]) || value.contributes[key].some(v => !v || typeof v !== 'object' || Array.isArray(v)))) throw Error(`Invalid contributes.${key}`);
  const locations = Object.fromEntries(ast.properties.map(p => [p.key.value, { line: p.loc.start.line, endLine: p.loc.end.line }]));
  return { value, source, locations, entry, identity: `${value.publisher}.${value.name}`.toLowerCase() };
}
function cite(entry, { line, endLine, against } = {}) {
  if (!entry) return null;
  const content = text(entry);
  const result = { file: entry.path, sha256: entry.sha256, size: entry.size, mode: `0${(entry.mode & 0o777).toString(8)}`, line: null, endLine: null };
  if (content === null || classify(entry) === 'native') return { ...result, snippet: `Binary/opaque bytes; header ${entry.data.subarray(0, 16).toString('hex')}. Contents not behaviorally analyzed.` };
  const lines = content.split('\n');
  if (!line) {
    const other = against && text(against);
    const previous = other === null || other === undefined ? [] : other.split('\n');
    let i = 0; while (i < Math.min(lines.length, previous.length) && lines[i] === previous[i]) i++;
    line = Math.min(lines.length, i + 1); endLine = Math.min(lines.length, line + 7);
  }
  const to = Math.min(endLine || line, line + 11, lines.length);
  const excerpt = lines.slice(line - 1, to).join('\n');
  return { ...result, line, endLine: to, snippet: excerpt.slice(0, 4096), excerptOnly: true, truncated: to < (endLine || lines.length) || excerpt.length > 4096 };
}
function fieldEvidence(m, key) { return m.locations[key] ? cite(m.entry, m.locations[key]) : { file: m.entry.path, sha256: m.entry.sha256, line: null, snippet: `${key} is absent from this manifest.` }; }
async function scan(archive, m) {
  const sourceFiles = [], scriptTextFiles = [], notAnalyzed = []; let bytes = 0, files = 0;
  const analyzed = new Set();
  // Preserve the original JS/manifest/document budget before admitting the new
  // script-text scope, so a bundle of scripts cannot displace existing checks.
  for (const entry of [...archive.entries.values()].sort((a, b) => Number(TEXT_SCRIPT.test(a.path)) - Number(TEXT_SCRIPT.test(b.path)) || (a.path < b.path ? -1 : a.path > b.path ? 1 : 0))) {
    const kind = classify(entry);
    const scriptText = TEXT_SCRIPT.test(entry.path);
    const eligible = JS.test(entry.path) || scriptText || entry.path === 'extension/package.json' || /(?:^|\/)(?:README[^/]*|tasks\.json)$/i.test(entry.path);
    let reason;
    if (kind === 'native') reason = 'Native/WASM inventory and hashes only; no disassembly or behavioral analysis';
    else if (!eligible && kind === 'executable' && entry.data.includes(0)) reason = 'Opaque executable inventory and hashes only; no text inspection';
    else if (!eligible) reason = kind === 'executable' ? 'Unsupported executable language; inventory/hash and text excerpt only' : 'Content hash comparison only; no semantic analysis';
    else if (entry.size > SOURCE_LIMITS.file || bytes + entry.size > SOURCE_LIMITS.total || files >= SOURCE_LIMITS.files) reason = 'Static source-analysis budget exceeded';
    else {
      const content = text(entry);
      if (content === null) reason = 'Not valid UTF-8 text';
      else { (scriptText ? scriptTextFiles : sourceFiles).push({ path: entry.path, content }); analyzed.add(entry.path); bytes += entry.size; files++; }
    }
    if (reason) notAnalyzed.push({ file: entry.path, kind, reason });
  }
  // Existing raw-evidence scanner; no registry, vulnerability or Jev clients.
  const raw = await new Promise(resolve => {
    const worker = new Worker(path.join(__dirname, 'worker.js'), { workerData: { packageName: m.identity, sourceFiles, scriptTextFiles }, resourceLimits: { maxOldGenerationSizeMb: 128, maxYoungGenerationSizeMb: 32 } });
    let settled = false;
    const finish = result => { if (settled) return; settled = true; clearTimeout(timer); void worker.terminate(); resolve(result); };
    const timer = setTimeout(() => finish({ error: 'Static scanner exceeded 15-second deadline' }), 15000);
    worker.once('message', report => finish({ report }));
    worker.once('error', () => finish({ error: 'Static scanner failed within resource limits' }));
    worker.once('exit', () => { if (!settled) finish({ error: 'Static scanner exited without a report' }); });
  });
  if (raw.error) { for (const file of analyzed) notAnalyzed.push({ file, reason: raw.error }); analyzed.clear(); }
  if (raw.report) raw.report.findings = raw.report.findings.map(f => {
    const entry = archive.entries.get(f.file);
    // Existing snippets may be normalized; only cite a line if an exact match exists.
    const source = entry && text(entry), at = source && f.snippet ? source.indexOf(f.snippet) : -1;
    return { ...f, line: at >= 0 ? source.slice(0, at).split('\n').length : null, evidenceKind: 'scanner-inference' };
  });
  return { ...raw, analyzed: [...analyzed], scriptTextFiles: raw.error ? [] : scriptTextFiles.map(file => file.path), notAnalyzed };
}
async function compareArchives(oldArchive, newArchive) {
  const before = manifest(oldArchive), after = manifest(newArchive);
  if (before.identity !== after.identity) throw Error(`Extension identity mismatch: ${before.identity} vs ${after.identity}`);
  const changes = [];
  for (const key of ['main', 'browser', 'activationEvents']) {
    const a = before.value[key], b = after.value[key];
    const comparable = v => key === 'activationEvents' ? [...new Set(v || [])].sort() : v ?? null;
    if (JSON.stringify(comparable(a)) !== JSON.stringify(comparable(b))) changes.push({
      severity: 'medium', category: key === 'activationEvents' ? 'activation-events-changed' : 'entry-point-changed', file: 'extension/package.json',
      rationale: `${key} changed in the declared manifest.`, snippet: `${JSON.stringify(a) ?? '(absent)'} → ${JSON.stringify(b) ?? '(absent)'}`,
      observed: `Declared ${key}: ${JSON.stringify(a) ?? '(absent)'} → ${JSON.stringify(b) ?? '(absent)'}`,
      inference: key === 'activationEvents' ? 'Activation timing may change. Actual host activation also depends on contributions and VS Code version; it was not run.' : 'The extension host may load a different entry point. Reachability and runtime behavior were not verified.',
      before: fieldEvidence(before, key), after: fieldEvidence(after, key)
    });
  }
  const inventory = [];
  for (const file of [...new Set([...oldArchive.entries.keys(), ...newArchive.entries.keys()])].sort()) {
    const a = oldArchive.entries.get(file), b = newArchive.entries.get(file);
    const changed = !a ? 'added' : !b ? 'removed' : a.sha256 !== b.sha256 ? 'modified' : (a.mode & 0o777) !== (b.mode & 0o777) ? 'mode-changed' : null;
    const kinds = [a, b].filter(Boolean).map(classify), executable = kinds.some(k => k !== 'other');
    inventory.push({ file, change: changed || 'unchanged', beforeKind: a ? classify(a) : null, afterKind: b ? classify(b) : null, beforeSha256: a?.sha256 || null, afterSha256: b?.sha256 || null });
    if (changed) changes.push({ severity: executable ? 'medium' : 'info', category: kinds.includes('native') ? 'native-binary-changed' : executable ? 'executable-file-changed' : 'file-changed', file,
      rationale: `${executable ? 'Executable candidate' : 'File'} ${changed}.`, snippet: `${a?.sha256 || '(absent)'} → ${b?.sha256 || '(absent)'}`,
      observed: `${file}: ${changed}${executable ? ` (${[...new Set(kinds)].join(', ')})` : ''}.`,
      inference: executable ? 'Classification uses file suffix, executable bits, shebang or binary header. Presence does not establish execution or malicious intent.' : 'Bytes or permissions differ; no behavioral conclusion follows from the hash.',
      before: cite(a, { against: b }), after: cite(b, { against: a }) });
  }
  const metadata = { before: inspectMetadata(oldArchive, before), after: inspectMetadata(newArchive, after) };
  const implicit = { before: implicitActivation(before), after: implicitActivation(after) };
  for (const key of ['contributes', 'extensionDependencies', 'extensionPack', 'extensionKind', 'capabilities', 'enabledApiProposals', 'engines']) {
    const a = before.value[key], b = after.value[key];
    if (fingerprint(a ?? null) !== fingerprint(b ?? null)) {
      const execution = key !== 'contributes' || ['commands', 'languages', 'views', 'customEditors', 'authentication', 'taskDefinitions', 'debuggers', 'typescriptServerPlugins', 'terminal', 'notebooks', 'mcpServerDefinitionProviders', 'languageModelTools', 'chatParticipants'].some(k => fingerprint(a?.[k] ?? null) !== fingerprint(b?.[k] ?? null));
      changes.push({ severity: execution ? 'medium' : 'info', category: 'extension-capabilities-changed', file: 'extension/package.json', rationale: `${key} changed.`, snippet: key, observed: `Declared ${key} changed.`, inference: 'Contribution, host capability, dependency and engine changes can affect activation or execution. Only selected activation rules are modeled; runtime behavior is not verified.', before: fieldEvidence(before, key), after: fieldEvidence(after, key) });
    }
  }
  if (fingerprint(implicit.before.events) !== fingerprint(implicit.after.events)) changes.push({ severity: 'medium', category: 'implicit-activation-changed', file: 'extension/package.json', rationale: 'Contribution-derived activation candidates changed.', snippet: JSON.stringify(implicit.after.events), observed: 'Contributed identifiers associated with implicit activation changed.', inference: implicit.after.basis, before: fieldEvidence(before, 'contributes'), after: fieldEvidence(after, 'contributes') });
  if (metadata.before.identity?.targetPlatform !== metadata.after.identity?.targetPlatform) changes.push({ severity: 'medium', category: 'target-platform-changed', file: 'extension.vsixmanifest', rationale: 'Declared target platform changed.', observed: 'VSIX target-platform declarations differ.', snippet: `${metadata.before.identity?.targetPlatform} → ${metadata.after.identity?.targetPlatform}`, inference: 'Platform-specific code may differ; compatibility is not verified.', before: cite(oldArchive.entries.get('extension.vsixmanifest')), after: cite(newArchive.entries.get('extension.vsixmanifest')) });
  // Full line diffs are bounded separately from short citations and overall output.
  let diffBudget = 512 * 1024;
  for (const change of changes.filter(c => ['file-changed', 'executable-file-changed', 'native-binary-changed'].includes(c.category))) {
    const a = oldArchive.entries.get(change.file), b = newArchive.entries.get(change.file);
    const first = a ? text(a) : '', second = b ? text(b) : '';
    if (classify(a || b) === 'native') change.diff = { complete: false, reason: 'Native content is not disassembled', rows: [] };
    else if (diffBudget <= 0) change.diff = { complete: false, reason: 'Aggregate diff budget exceeded', rows: [] };
    else { const diff = lineDiff(first, second, { maxChars: Math.min(65536, diffBudget) }), size = Buffer.byteLength(JSON.stringify(diff)); if (size > diffBudget) change.diff = { complete: false, reason: 'Aggregate diff budget exceeded', rows: [] }; else { change.diff = diff; diffBudget -= size; } }
  }
  const removed = inventory.filter(x => x.change === 'removed'), added = inventory.filter(x => x.change === 'added');
  const renameCandidates = []; let renamesTruncated = false;
  for (const a of removed) for (const b of added) if (a.beforeSha256 === b.afterSha256) {
    if (renameCandidates.length < 100) renameCandidates.push({ before: a.file, after: b.file, sha256: a.beforeSha256, interpretation: 'Same bytes at different paths; rename is inferred, not proven.' });
    else renamesTruncated = true;
  }
  const versionChange = before.value.version === after.value.version ? 'unchanged-version' : require('../../src/semver').compare(after.value.version, before.value.version) < 0 ? 'downgrade' : 'different-version';
  const oldScan = await scan(oldArchive, before), newScan = await scan(newArchive, after);
  const oldSurfaces = executableSurfaces(before), newSurfaces = executableSurfaces(after);
  const entryPoints = [...new Set([...oldSurfaces.map(x => x.field), ...newSurfaces.map(x => x.field), 'main', 'browser'])].sort((a,b) => a === 'main' ? -1 : b === 'main' ? 1 : a === 'browser' ? -1 : b === 'browser' ? 1 : a.localeCompare(b, 'en')).map(field => {
    const a = oldSurfaces.find(x => x.field === field), b = newSurfaces.find(x => x.field === field);
    return { field, before: a?.target || null, after: b?.target || null, type: b?.type || a?.type || 'entry', beforeResolved: resolveSurface(oldArchive, a?.target).resolved, afterResolved: resolveSurface(newArchive, b?.target).resolved };
  });
  const imports = { before: importInventory(oldArchive, oldScan.analyzed), after: importInventory(newArchive, newScan.analyzed) };
  const findingKey = f => fingerprint({ category: f.category, severity: f.severity, file: f.file, snippet: f.snippet });
  const oldFindings = oldScan.report?.findings || [], newFindings = newScan.report?.findings || [];
  const scannerDelta = { introduced: newFindings.filter(f => !oldFindings.some(o => findingKey(o) === findingKey(f))), existing: newFindings.filter(f => oldFindings.some(o => findingKey(o) === findingKey(f))), removed: oldFindings.filter(f => !newFindings.some(n => findingKey(n) === findingKey(f))) };
  const unresolved = entryPoints.filter(e => e.after && !e.afterResolved && e.type === 'entry');
  const notAnalyzed = [
    'No installation, execution, extension-host loading, sandbox detonation or runtime/network observation.',
    'Offline: registry origin (VS Code Marketplace/Open VSX), publisher ownership, signatures, provenance and vulnerability advisories are not verified.',
    'Only declared publisher.name identity is compared; a matching declaration is not publisher authentication.',
    'Native/WASM behavior, unsupported languages, nested archives, external dependencies and runtime-fetched payloads are not analyzed.',
    'Only selected implicit activation rules and literal JS imports are inventoried; engine compatibility, full reachability, external module resolution and VS Code API behavior are not verified.',
    'The source scanner uses existing npm-oriented heuristics on supplied text; findings are indicators, not proof of extension behavior.',
    'Selected Python, shell, Ruby and PowerShell text receives neutral text/comment checks and narrow existing Python signals; their runtime behavior and imports are not modeled.',
    ...unresolved.map(e => `Unresolved new ${e.field} target: ${e.after}; only bounded literal local candidates were checked.`)
  ];
  const changedExecution = changes.filter(c => c.severity === 'medium').length;
  const incomplete = metadata.after.status === 'missing' || !imports.after.complete || newScan.error || newScan.notAnalyzed.some(x => x.kind !== 'other');
  const verdict = newScan.report?.verdict === 'block' ? 'block' : changedExecution || unresolved.length || newScan.error || newScan.report?.verdict === 'review' || incomplete ? 'review' : 'safe';
  const report = {
    schemaVersion: 2, policy: POLICY, workflow: 'local-vsix-update-review', identity: before.identity,
    versions: { before: before.value.version, after: after.value.version },
    artifacts: { before: { sha256: oldArchive.sha256, size: oldArchive.size }, after: { sha256: newArchive.sha256, size: newArchive.size } },
    scannerBuildId: BUILD_ID, verdict,
    summary: changedExecution ? `${changedExecution} execution-surface change(s) need review; ${changes.length} total changes.` : `${changes.length} file change(s); no declared entry-point, activation-event or executable-file changes observed.`,
    findings: changes.sort((a,b) => (a.severity === 'medium' ? 0 : 1) - (b.severity === 'medium' ? 0 : 1)), entryPoints, inventory, metadata, implicitActivation: implicit, imports, scannerDelta, renameCandidates, renamesTruncated, versionNotice: versionChange === 'unchanged-version' ? 'Archive bytes may change without a version change; review the exact hashes.' : versionChange === 'downgrade' ? 'The proposed version is lower than the baseline. This comparison does not authorize a downgrade.' : 'Version order is supplied by the user; an increase is not proof of trust.', scans: { before: oldScan, after: newScan },
    coverage: { completeForSupportedChecks: !incomplete, mode: 'offline-static', sourceLimits: SOURCE_LIMITS, notAnalyzed },
    approval: { scope: 'Local demo review only; no installation or authorization token is produced.' }
  };
  // Pair, evidence, scanner and prototype code bind each local review decision.
  const fs = require('node:fs');
  const prototypeBuild = fingerprint(['archive.js', 'compare.js', 'worker.js', 'metadata.js', 'diff.js', 'surfaces.js', 'graph.js', 'offline.js'].map(f => sha256(fs.readFileSync(path.join(__dirname, f)))));
  report.prototypeBuildId = prototypeBuild;
  if (Buffer.byteLength(JSON.stringify(report)) > 8 * 1024 * 1024) throw Error('Comparison evidence exceeds 8 MiB output budget; nothing approved.');
  report.reviewId = fingerprint(report);
  return report;
}
async function compareVsix(oldFile, newFile) { return compareArchives(await readVsix(oldFile), await readVsix(newFile)); }
module.exports = { POLICY, text, SOURCE_LIMITS, classify, manifest, compareArchives, compareVsix };
