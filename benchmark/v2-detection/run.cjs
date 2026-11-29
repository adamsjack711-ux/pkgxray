'use strict';
const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto'),cp=require('node:child_process');
const {auditEvidence}=require('../../src/auditor');
const contractBytes=fs.readFileSync(path.join(__dirname,'cases-v1.json'));const contract=JSON.parse(contractBytes);
const rows=contract.cases.map(c=>{
 const r=auditEvidence(c.evidence);const categories=[...new Set(r.findings.map(f=>f.category))].sort();
 const verdictPass=r.verdict===c.expectedVerdict;
 const requiredPass=c.requiredCategories.every(x=>categories.includes(x));const forbiddenPass=c.forbiddenCategories.every(x=>!categories.includes(x));
 return {id:c.id,group:c.group,expectedVerdict:c.expectedVerdict,requiredCategories:c.requiredCategories,forbiddenCategories:c.forbiddenCategories,actualVerdict:r.verdict,categories,verdictPass,requiredPass,forbiddenPass,passed:verdictPass&&requiredPass&&forbiddenPass,skipped:false};
});
const group=key=>{const selected=rows.filter(r=>r.group===key);return {passed:selected.filter(r=>r.passed).length,total:selected.length,skipped:0};};
const report={schemaVersion:1,contractVersion:contract.contractVersion,contractSha256:crypto.createHash('sha256').update(contractBytes).digest('hex'),sourceCommit:cp.execFileSync('git',['rev-parse','HEAD'],{cwd:path.join(__dirname,'../..'),encoding:'utf8'}).trim(),sourceBuildId:require('../../src/artifact').BUILD_ID,fixtureExecution:'none: source is provided only as strings to auditEvidence',passed:rows.filter(r=>r.passed).length,total:rows.length,skipped:0,groups:Object.fromEntries([...new Set(rows.map(r=>r.group))].map(g=>[g,group(g)])),rows};
console.log(JSON.stringify(report,null,2));process.exitCode=rows.every(r=>r.passed)?0:1;
