'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const {createFlowAnalysis}=require('../src/flow-analysis');
const matrix=require('../validation/flow-dynamic-map-v1/matrix-v1.json');
for(const row of matrix.cases)test(row.id,()=>{
 const run=createFlowAnalysis([{path:'index.js',content:row.source}]);
 const result=run.analyze('index.js');
 assert.equal(result.status,row.expectedStatus,JSON.stringify(result.gaps));
 assert.equal(result.hints.some(h=>h.kind==='credential-export'),row.expectedCredentialExport,JSON.stringify(result.hints));
});
