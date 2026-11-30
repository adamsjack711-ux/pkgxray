'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { directHttpCalls, LIMITS } = require('../src/http-call-facts');
const { auditEvidence } = require('../src/auditor');
const contract = require('../ci/v2-engineering-evidence-v1/network-capability-contract-v1.json');
for (const item of contract.cases) test(item.id, () => {
  const actual = directHttpCalls(item.source);
  assert.equal(actual.calls.length, item.expected.calls);
  for (const call of actual.calls) {
    assert.equal(call.line, item.expected.line);
    assert.match(item.source.slice(call.start, call.end), /^require\(/);
  }
  const report = auditEvidence({ packageName: 'inert-http-fact', sourceFiles: {
    'package.json': JSON.stringify({ name: 'inert-http-fact', version: '1.0.0', license: 'MIT', repository: 'https://github.com/example/inert' }),
    'index.js': item.source
  }});
  const facts = report.findings.filter(f => f.category === 'network-access');
  assert.equal(facts.length, item.expected.calls ? 1 : 0);
  for (const fact of facts) {
    assert.equal(fact.severity, 'info');
    assert.equal(fact.line, item.expected.line);
    assert.match(fact.snippet, /require\(/);
  }
  if (item.expected.calls) assert.ok(!report.findings.some(f => f.category === 'network-access' && f.severity !== 'info'));
});
test('bounded source, AST nodes, depth and invalid syntax never establish a call', () => {
  for (const source of ["require('https').get('https://example.invalid');"+' '.repeat(LIMITS.bytes),
    'require;'+ '0;'.repeat(26000),
    'require;'+ '['.repeat(140)+'0'+']'.repeat(140),
    "require('https').get(" ]) {
    const result = directHttpCalls(source);
    assert.equal(result.status, 'unsupported');
    assert.deepEqual(result.calls, []);
  }
});
for (const item of require('../ci/v2-engineering-evidence-v1/network-capability-contract-v1.1.json').cases) test(item.id, () => {
  assert.equal(directHttpCalls(item.source).calls.length, item.expected.helperCalls);
  const report = auditEvidence({ packageName: 'inert-http-scope', sourceFiles: {
    'package.json': JSON.stringify({ name: 'inert-http-scope', version: '1.0.0', license: 'MIT' }),
    [item.file]: item.source
  }});
  assert.equal(report.findings.filter(f => f.category === 'network-access').length, item.expected.networkFacts);
});
