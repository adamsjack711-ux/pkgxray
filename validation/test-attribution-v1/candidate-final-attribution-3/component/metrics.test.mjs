import test from 'node:test';
import assert from 'node:assert/strict';
import { collect, validate } from './metrics.mjs';
const fixture = () => ({
  monitoring: async () => ({ requests: 0, confirmedRuns: 0, unclassifiedRuns: 0, complete: true }),
  localTesting: async () => ({ since: null, today: { attempts: 0, responses: 0 } }),
  npm: async () => ({ start: '2026-10-01', end: '2026-10-30', downloads: Array.from({length:30},(_,i)=>({day:`2026-10-${String(i+1).padStart(2,'0')}`,downloads:0})) }),
  repository: async () => ({ stargazers_count: 0, forks_count: 0, permissions: { admin: true } }),
  views: async () => ({ count: 0, uniques: 0 }), clones: async () => ({ count: 0, uniques: 0 }),
  cloudflare: async () => ({ requests: 0, errors: 0, daily: Array.from({length:7},()=>({requests:0,errors:0})) })
});
test('a genuine zero remains available; user count stays unknown and GitHub fields are minimized', async () => {
  const data = await collect(fixture());
  assert.equal(data.uniqueUsers, null);
  assert.ok(Object.values(data.sources).every(s => s.status === 'available'));
  assert.deepEqual(data.sources.repository.data, { stargazers_count: 0, forks_count: 0 });
});
test('failed or malformed sources are unavailable without zeros, leaked secrets or lost healthy sources', async () => {
  const loaders = fixture();
  loaders.cloudflare = async () => { throw new Error('Bearer secret-do-not-leak'); };
  loaders.views = async () => ({ count: null, uniques: -1 });
  const data = await collect(loaders);
  for (const name of ['cloudflare','views']) { assert.equal(data.sources[name].status, 'unavailable'); assert.equal(data.sources[name].data, undefined); }
  assert.equal(data.sources.npm.status, 'available');
  assert.doesNotMatch(JSON.stringify(data), /secret-do-not-leak|Bearer/);
});
test('incomplete npm days and mismatched periods cannot masquerade as a complete series', async () => {
  const data = await fixture().npm();
  data.downloads[2].day = '2026-11-08';
  assert.throws(() => validate('npm', data));
  const other = await fixture().npm(); other.end = '2026-11-08';
  assert.throws(() => validate('npm', other));
});
