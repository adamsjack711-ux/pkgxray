"use strict";
const test=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto');
const root=path.resolve(__dirname,'..'),directory=path.join(root,'benchmark/authenticated-changes-v1');
test('authenticated changes v1 contract remains frozen with 28 explicit outcomes',()=>{
 const bytes=fs.readFileSync(path.join(directory,'contract.json'));const expected=fs.readFileSync(path.join(directory,'contract.sha256'),'utf8').split(/\s/)[0];
 assert.equal(crypto.createHash('sha256').update(bytes).digest('hex'),expected);
 const c=JSON.parse(bytes);assert.equal(c.cases.length,28);assert.equal(new Set(c.cases.map(c=>c.id)).size,28);
 for(const item of c.cases){assert.ok([0,2,3].includes(item.expected.exit));assert.equal(item.expected.installationApproved,false);assert.equal(item.baseline.status,'unsupported');}
});
test('authenticated changes CLI matches every frozen outcome with no skips',{timeout:180000},()=>{
 const report=require('../benchmark/authenticated-changes-v1/run').run(root);
 assert.equal(report.skipped,0);assert.equal(report.total,28);
 if(!fs.existsSync(path.join(root,'src/change-snapshot-prepare.js'))){assert.equal(report.unsupported,28);assert.equal(report.passed,0);return;}
 assert.equal(report.unsupported,0);
 assert.equal(report.passed,28,JSON.stringify(report.rows.filter(r=>!r.passed),null,2));
});

test('authenticated changes supplementary contracts retain explicit frozen regressions',()=>{
 for(const version of ['v1.1','v1.2']){const bytes=fs.readFileSync(path.join(directory,'contract-'+version+'.json'));const expected=fs.readFileSync(path.join(directory,'contract-'+version+'.sha256'),'utf8').split(/\s/)[0];assert.equal(crypto.createHash('sha256').update(bytes).digest('hex'),expected);}
});
test('authenticated changes supplementary CLI regressions match frozen outcomes',{timeout:60000},()=>{
 const report=require('../benchmark/authenticated-changes-v1/run-v1.1').run(root);assert.equal(report.total,3);assert.equal(report.skipped,0);
 if(!fs.existsSync(path.join(root,'src/change-snapshot-prepare.js'))){assert.equal(report.unsupported,3);assert.equal(report.passed,0);return;}
 assert.equal(report.passed,3,JSON.stringify(report.rows.filter(r=>!r.passed),null,2));
});
