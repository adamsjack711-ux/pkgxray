'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { createFlowAnalysis } = require('../src/flow-analysis');
const matrix = require('../validation/flow-map-prototype-v1/array-wrappers-v1.json');
for (const fixture of matrix.cases) test(fixture.id + ' benign array wrapper', () => {
  const result = createFlowAnalysis([{ path: 'index.js', content: fixture.source }]).analyze('index.js');
  assert.equal(result.status, 'parsed', JSON.stringify(result.gaps));
  assert.equal(result.hints.some(hint => hint.kind === 'credential-export'), false);
});
