'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { createFlowAnalysis } = require('../src/flow-analysis');
const matrix = require('../validation/flow-map-prototype-v1/conditional-v1.json');
for (const fixture of matrix.cases) test(fixture.id + ' ' + fixture.expected, () => {
  const result = createFlowAnalysis([{ path: 'index.js', content: fixture.source }]).analyze('index.js');
  if (fixture.expected === 'safe-parsed') {
    assert.equal(result.status, 'parsed', JSON.stringify(result.gaps));
    assert.equal(result.hints.some(hint => hint.kind === 'credential-export'), false);
  } else if (fixture.expected === 'credential-export') {
    assert.ok(result.hints.some(hint => hint.kind === 'credential-export'));
  } else {
    assert.equal(result.status, 'unmodeled');
    assert.ok(result.gaps.some(gap => gap.relevant && gap.reason === fixture.expected), JSON.stringify(result.gaps));
  }
});
