#!/usr/bin/env node
'use strict';
// Freeze a documented npm Registry search cohort before any package scans.
const fs = require('node:fs');
const path = require('node:path');
const { createHash } = require('node:crypto');
const { valid } = require('../src/vendor/semver');
const SOURCE_URL = 'https://registry.npmjs.org/-/v1/search?text=keywords%3Autility&size=250&quality=0&popularity=1&maintenance=0';
const sha256 = text => createHash('sha256').update(text).digest('hex');
function freezeRanking(raw, { observedAt, legacySha256 } = {}) {
  const source = JSON.parse(raw);
  if (!Number.isFinite(Date.parse(observedAt)) || !Array.isArray(source.objects) || !source.objects.length || source.objects.length > 250 || !Number.isSafeInteger(source.total) || source.total < source.objects.length) throw Error('Invalid ranking snapshot');
  const seen = new Set();
  const packages = source.objects.map((item, i) => {
    const { name, version } = item.package || {};
    if (typeof name !== 'string' || !/^(?:@[a-z0-9][a-z0-9._-]*\/)?[a-z0-9][a-z0-9._-]*$/.test(name) || typeof version !== 'string' || valid(version) !== version || seen.has(name) || !Number.isFinite(item.searchScore)) throw Error('Invalid or duplicate ranking entry');
    seen.add(name);
    return { rank: i + 1, name, version, searchScore: item.searchScore };
  });
  return { schemaVersion: 1, observedAt, source: { url: SOURCE_URL,
    documentation: 'https://github.com/npm/registry/blob/main/docs/REGISTRY-API.md#get-v1search',
    criterion: 'npm Registry response order, popularity=1, quality=0, maintenance=0',
    scope: 'First 250 search results matching keywords:utility. This is a selected utility cohort, not a global npm ranking or a download ranking.',
    responseSha256: sha256(raw), totalMatches: source.total, responseTime: source.time },
    legacy: { path: 'src/data/top1000.txt', sha256: legacySha256, preserved: true }, packages };
}
async function main(argv) {
  const args = {};
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--fetch') args.fetch = true;
    else if (['--input', '--out-dir', '--observed-at'].includes(argv[i]) && argv[i + 1] && !argv[i + 1].startsWith('--')) args[argv[i].slice(2)] = argv[++i];
    else throw Error('Usage: freeze-npm-ranking.js (--fetch | --input source.json) --out-dir DIR [--observed-at ISO_DATE]');
  }
  if (!args['out-dir'] || Boolean(args.fetch) === Boolean(args.input)) throw Error('Choose exactly one of --fetch or --input and supply --out-dir');
  let raw;
  if (args.fetch) {
    // The shared HTTP client caps the complete response body, including reads.
    const response = await require('../src/http-client').requestText(SOURCE_URL, { maxBytes: 2 * 1024 * 1024 });
    if (response.statusCode !== 200) throw Error(`Registry HTTP ${response.statusCode}`);
    raw = response.body;
  } else raw = fs.readFileSync(args.input, 'utf8');
  const legacy = fs.readFileSync(path.join(__dirname, '../src/data/top1000.txt'));
  const manifest = freezeRanking(raw, { observedAt: args['observed-at'] || new Date().toISOString(), legacySha256: sha256(legacy) });
  fs.mkdirSync(args['out-dir'], { recursive: true });
  fs.writeFileSync(path.join(args['out-dir'], 'source.json'), raw);
  fs.writeFileSync(path.join(args['out-dir'], 'manifest.json'), JSON.stringify(manifest, null, 2) + '\n');
  fs.writeFileSync(path.join(args['out-dir'], 'packages.txt'), '# Frozen exact versions; see manifest.json for source, date and selection scope.\n' + manifest.packages.map(p => `${p.name}@${p.version}`).join('\n') + '\n');
  console.log(`Frozen ${manifest.packages.length} exact npm versions; no package scanned or executed.`);
}
if (require.main === module) main(process.argv.slice(2)).catch(e => { console.error(e.message); process.exitCode = 1; });
module.exports = { freezeRanking, SOURCE_URL };
