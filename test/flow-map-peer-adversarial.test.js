'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const {createFlowAnalysis}=require('../src/flow-analysis');
const matrix=require('../validation/flow-map-peer-v1/frozen-matrix-v1.json');
for(const c of [...matrix.cases,require('../validation/flow-map-peer-v1/frozen-overflow-v1.json')])test(c.id,()=>{
 const r=createFlowAnalysis([{path:'index.js',content:c.source}]).analyze('index.js');
 const hint=r.hints.some(h=>h.kind==='credential-export');
 if(c.expected==='safe-parsed'){assert.equal(r.status,'parsed',JSON.stringify(r.gaps));assert.equal(hint,false);}
 else if(c.expected==='credential-export')assert.equal(hint,true,JSON.stringify({status:r.status,gaps:r.gaps}));
 else assert.ok(hint||r.status!=='parsed',JSON.stringify({status:r.status,hints:r.hints,gaps:r.gaps}));
});
