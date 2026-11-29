'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const { redact } = require('../src/jev-redaction');
const { prepareReview } = require('../src/jev-review');
const { advice } = require('../src/bundle-advice');
const hash = text => createHash('sha256').update(text).digest('hex');

test('masking preserves UTF-16 coordinates and every CR/LF while redacting known multiline secrets', () => {
  const secret = 'inert-🔐\r\nkey';
  const text = `prefix\n${secret}\r\nsuffix`;
  const masked = redact(text, { secrets: [secret] });
  assert.equal(masked.length, text.length);
  assert.deepEqual([...masked.matchAll(/[\r\n]/g)].map(m => m.index), [...text.matchAll(/[\r\n]/g)].map(m => m.index));
  assert.equal(masked.includes(secret), false);
  assert.equal(masked.slice(-6), 'suffix');
});

test('masked excerpt hashes commit wire text, keep original path commitment and do not mutate evidence', () => {
  const credential = 'sk-proj-INERTONLY0123456789ABCDEF';
  const text = `ordinary\nconst clientCredential = "${credential}";\nfinish`;
  const input = { sourceFiles: { 'README.md': text } };
  const before = JSON.stringify(input);
  const result = prepareReview(input);
  const excerpt = result.request.state.excerpts[0];
  assert.equal(excerpt.textRedacted, true);
  assert.equal(excerpt.hashScope, 'wire-text');
  assert.equal(excerpt.sha256, hash(excerpt.text));
  assert.notEqual(excerpt.sha256, hash(text));
  assert.equal(excerpt.filePathSha256, hash('README.md'));
  assert.equal(excerpt.endOffset - excerpt.startOffset, excerpt.text.length);
  assert.equal(JSON.stringify(input), before);
});

test('invalid optional key configuration cannot block disabled bundle advice or scanner output', async () => {
  const input = { sourceFiles: { 'README.md': 'ordinary harmless text' } };
  const report = { verdict: 'SAFE', findings: [] };
  const before = JSON.stringify({ input, report });
  const result = await advice(input, report, { optIn: false, apiKey: '\ninvalid\n', request: () => assert.fail('disabled advice request') });
  assert.equal(result.status, 'off');
  assert.equal(result.requests, 0);
  assert.equal(JSON.stringify({ input, report }), before);
});
