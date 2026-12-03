'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const {advice}=require('../src/bundle-advice');
const {prepareReview,MODEL}=require('../src/jev-review');
const key='synthetic-private-marker-739';
const input={sourceFiles:{'README.md':'Review this inert example.','index.js':'module.exports = 7;','.env':key}};
const report={verdict:'review',findings:[]};
const answer=b=>({model:MODEL,answers:Object.fromEntries(Object.keys(b.questions).map(id=>[id,{type:'noul',noul:0.2}])),usage:{input_tokens:1,output_tokens:1}});
const options=request=>({optIn:true,apiKey:key,request});
test('JSE01 off',async()=>{
 const before=structuredClone(report);const r=await advice(input,report,{...options(()=>assert.fail('transport')),optIn:false});
 assert.equal(r.status,'off');assert.equal(r.requests,0);assert.deepEqual(report,before);
});
test('JSE02 singleton redaction, complete order and shared deadline',async()=>{
 const selected=prepareReview(input,report,{secrets:[key]}).request.state.excerpts;assert.equal(selected.length,2);
 const before=structuredClone(report),sent=[];
 const r=await advice(input,report,options(async(_,o)=>{const b=JSON.parse(o.body);assert.equal(b.state.excerpts.length,1);assert.deepEqual(Object.keys(b.questions),[b.state.excerpts[0].id]);assert.equal(o.timeoutMs,15000);assert.ok(!o.body.includes(key));sent.push({excerpt:b.state.excerpts[0],deadline:o.deadline});return answer(b)}));
 assert.equal(r.status,'completed');assert.deepEqual(sent.map(s=>s.excerpt),selected);assert.equal(new Set(sent.map(s=>s.deadline)).size,1);assert.equal(r.requests,2);assert.equal(r.classifications.length,2);assert.ok(!JSON.stringify(r).includes(key));assert.deepEqual(report,before);
});
test('JSE03 unavailable',async()=>{const r=await advice(input,report,{...options(()=>assert.fail('transport')),apiKey:''});assert.equal(r.status,'unavailable');assert.equal(r.requests,0)});
test('JSE04 timeout remains advisory and private',async()=>{const r=await advice(input,report,options(async()=>{throw Error(key+' raw submitted text')}));assert.equal(r.status,'unavailable');assert.equal(r.advisoryOnly,true);assert.ok(!JSON.stringify(r).includes(key));assert.ok(!JSON.stringify(r).includes('raw submitted text'))});
test('JSE05 malformed response',async()=>{const r=await advice(input,report,options(async(_,o)=>{const b=JSON.parse(o.body),a=answer(b);a.answers[Object.keys(b.questions)[0]].noul='invalid';return a}));assert.equal(r.status,'unavailable')});
test('JSE06 invented citation rejected',async()=>{const r=await advice(input,report,options(async(_,o)=>{const a=answer(JSON.parse(o.body));a.answers['invented-file-line-999']={type:'noul',noul:0.2};return a}));assert.equal(r.status,'unavailable')});
for(const [id,one]of [['JSE07',false],['JSE08',true]])test(id+' shared deadline enforced by review boundary',async t=>{
 let clock=100000,calls=0;t.mock.method(Date,'now',()=>clock);
 const fixture=one?{sourceFiles:{'README.md':'inert'}}:input;
 const r=await advice(fixture,report,options(async(_,o)=>{calls++;const a=answer(JSON.parse(o.body));clock+=15001;return a}));
 assert.equal(r.status,'unavailable');assert.equal(calls,1);assert.equal(r.selection.completedSelection,false);
});
