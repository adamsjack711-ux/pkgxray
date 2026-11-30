import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import vm from 'node:vm';
const source = await fs.readFile(new URL('app.js', import.meta.url), 'utf8');
class Element {
  constructor() { this.children = []; this.textContent = ''; this.attributes = {}; }
  append(...nodes) { this.children.push(...nodes); }
  replaceChildren(...nodes) { this.children = nodes; }
  setAttribute(key, value) { this.attributes[key] = value; }
  addEventListener() {}
}
async function render(sources) {
  const elements = new Map();
  const context = vm.createContext({ location: { origin: 'http://127.0.0.1:8798' }, document: {
    getElementById(id) { if (!elements.has(id)) elements.set(id, new Element()); return elements.get(id); },
    createElement() { return new Element(); }, createElementNS() { return new Element(); }
  }, fetch: async () => ({ ok: true, json: async () => ({ updatedAt: '2026-11-29T12:00:00Z', sources }) }), setInterval() {} });
  vm.runInContext(source, context);
  for (let i=0; i<10 && vm.runInContext('busy', context); i++) await new Promise(resolve => setImmediate(resolve));
  return elements;
}
const ok = data => ({ status: 'available', data });
const sources = () => ({
  monitoring: ok({ requests: 28, confirmedRuns: 2, unclassifiedRuns: 1, complete: true, start: '2026-10-24', end: '2026-10-30' }),
  localTesting: ok({ since: null, today: { responses: 0, attempts: 0 } }),
  npm: ok({ start: '2026-10-01', end: '2026-10-30', downloads: Array.from({length:30},(_,i)=>({day:`2026-10-${String(i+1).padStart(2,'0')}`,downloads:i+1})) }),
  repository: ok({ stargazers_count: 3, forks_count: 1 }), views: ok({ count: 10, uniques: 5 }), clones: ok({count:8,uniques:2}),
  cloudflare: ok({ requests: 42, errors: 0, start:'2026-10-24',end:'2026-10-30',daily:Array.from({length:7},(_,i)=>({day:`2026-10-${i+24}`,requests:6,errors:0})) })
});
test('page renders independent periods, totals, charts and genuine zero errors', async () => {
  const elements = await render(sources());
  assert.equal(elements.get('npm-week').textContent, '189');
  assert.equal(elements.get('npm-month').textContent, '465');
  assert.equal(elements.get('visitors').textContent, '5');
  assert.equal(elements.get('mcp').textContent, '42');
  assert.equal(elements.get('known-tests').textContent, '28');
  assert.equal(elements.get('manual-tests').textContent, 'Not recorded yet');
  assert.equal(elements.get('test-url').textContent, 'http://127.0.0.1:8798/test/mcp');
  assert.match(elements.get('mcp-errors').textContent, /^0 Worker/);
  assert.equal(elements.get('npm-chart').children[0].children.filter(n => n.attributes.rx).length, 30);
});
test('unavailable source displays a dash and connection warning while healthy metrics remain', async () => {
  const data = sources(); data.cloudflare = { status: 'unavailable' };
  const elements = await render(data);
  assert.equal(elements.get('mcp').textContent, '—');
  assert.equal(elements.get('npm-week').textContent, '189');
  assert.match(elements.get('status').textContent, /1 connection\(s\) unavailable/);
});
