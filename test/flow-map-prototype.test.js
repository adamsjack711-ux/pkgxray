'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { createFlowAnalysis } = require('../src/flow-analysis');
const matrix = require('../validation/flow-map-prototype-v1/matrix-v1.json');

for (const fixture of matrix.cases) test(fixture.id + ' ' + fixture.expected, () => {
  const result = createFlowAnalysis([{ path: 'index.js', content: fixture.source }]).analyze('index.js');
  if (fixture.expected === 'safe-parsed') {
    assert.equal(result.status, 'parsed', JSON.stringify(result.gaps));
    assert.equal(result.hints.some(hint => hint.kind === 'credential-export'), false);
  } else {
    assert.equal(result.status, 'unmodeled');
    assert.ok(result.gaps.some(gap => gap.relevant && gap.reason === matrix.expectedPrototypeReason), JSON.stringify(result.gaps));
  }
});
