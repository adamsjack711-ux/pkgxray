'use strict';
// Scanner-only in-memory mutations. No submitted fixture source is executed and
// no checkout files are changed. The same frozen contract must catch each loss.
const fs=require('node:fs'),path=require('node:path'),Module=require('node:module');
const root=path.join(__dirname,'../..');
const flow=path.join(root,'src/flow-analysis.js');const source=fs.readFileSync(flow,'utf8');
const boundary=source.split('\n').find(line=>line.includes('.test(normalized)'));
const dynamic="        if (typeof args[0]?.value !== 'string') gap('dynamic module load', node);";
if(!boundary||!source.includes(dynamic))throw Error('Mutation control locations changed; review the control');
const cases=require('./cases-v1.json').cases;
const rows=[];
for(const [id,changed]of [['new-key-classification-removed',source.replace(boundary,'  return false;')],['dynamic-require-gap-removed',source.replace(dynamic,'')]]){
 for(const file of ['src/flow-analysis.js','src/sensitive-flows.js','src/auditor.js'])delete require.cache[require.resolve(path.join(root,file))];
 const instance=new Module(flow,module);instance.filename=flow;instance.paths=Module._nodeModulePaths(path.dirname(flow));require.cache[flow]=instance;instance._compile(changed,flow);
 const {auditEvidence}=require(path.join(root,'src/auditor.js'));
 const failed=cases.filter(c=>{const r=auditEvidence(c.evidence);const categories=r.findings.map(f=>f.category);return r.verdict!==c.expectedVerdict||c.requiredCategories.some(category=>!categories.includes(category))||c.forbiddenCategories.some(category=>categories.includes(category));}).map(c=>c.id);
 rows.push({id,detected:failed.length>0,failedCases:failed.length,totalCases:cases.length,failed});
}
console.log(JSON.stringify({sourceCommit:require('node:child_process').execFileSync('git',['rev-parse','HEAD'],{cwd:root,encoding:'utf8'}).trim(),sourceBuildId:require(path.join(root,'src/artifact')).BUILD_ID,contractSha256:require('node:crypto').createHash('sha256').update(fs.readFileSync(path.join(__dirname,'cases-v1.json'))).digest('hex'),detected:rows.filter(r=>r.detected).length,total:rows.length,skipped:0,fixtureExecution:false,checkoutFilesChanged:false,rows},null,2));
process.exitCode=rows.every(r=>r.detected)?0:1;
