'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { freezeRanking } = require('../scripts/freeze-npm-ranking');
const { readList, parseArgs } = require('../scripts/validate-at-scale');
const raw = fs.readFileSync(path.join(__dirname,'fixtures/npm-ranking.json'),'utf8');
const opts = { observedAt:'2026-11-30T00:00:00.000Z', legacySha256:'test-only' };
test('offline ranking ingestion preserves provider order, scoped exact versions and provenance', () => {
  const result=freezeRanking(raw,opts);
  assert.deepEqual(result.packages.map(p=>`${p.name}@${p.version}`),['utility-one@2.1.0','@scope/utility-two@1.0.0-beta.1']);
  assert.match(result.source.scope,/not a global/);
  assert.match(result.source.responseSha256,/^[a-f0-9]{64}$/);
  assert.equal(result.legacy.preserved,true);
  const defaults=parseArgs(['node','script']);
  assert.equal(defaults.cohort,'npm-utility-popularity-2026-11-30');
  const refs=readList(defaults.list,1000);
  assert.equal(refs.length,250);
  assert.ok(refs.every(ref=>/@\d+\.\d+\.\d+/.test(ref)));
  const manifest=JSON.parse(fs.readFileSync(path.join(path.dirname(defaults.list),'manifest.json')));
  assert.deepEqual(refs,manifest.packages.map(p=>`${p.name}@${p.version}`));
});
test('malformed, duplicate or unpinned ranking entries fail before a scan', () => {
  const source=JSON.parse(raw);
  for (const value of [null,'latest','^1.0.0','v1.0.0','=1.0.0','../bad']) {
    const changed=structuredClone(source);changed.objects[0].package.version=value;
    assert.throws(()=>freezeRanking(JSON.stringify(changed),opts),/Invalid/);
  }
  source.objects[1].package.name=source.objects[0].package.name;
  assert.throws(()=>freezeRanking(JSON.stringify(source),opts),/duplicate/);
  assert.throws(()=>freezeRanking(raw,{observedAt:'not-a-date'}),/Invalid/);
});
