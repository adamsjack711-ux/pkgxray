'use strict';
// Both modules are trusted scanner implementations. Fixtures are parsed only.
const fs=require('node:fs'),crypto=require('node:crypto'),path=require('node:path');
const root=path.resolve(__dirname,'../..'),base='/Users/jackadamslovell/Documents/pkgxray-2.0-engineering-evidence';
const baseline=require(base+'/src/flow-analysis'),candidate=require(root+'/src/flow-analysis');
const hash=p=>crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex');
if(hash(base+'/src/flow-analysis.js')!=='770d3373c4b077c4a4b9d71b984678798e49d8939e32fab4900b7800e0fd177e')throw Error('baseline source changed');
const groups={original6:require('../flow-dynamic-map-v1/matrix-v1.json').cases,peer20:require('./frozen-matrix-v1.json').cases,overflow1:[require('./frozen-overflow-v1.json')],constructor10:require('./frozen-constructor-v1.json').cases,namespace6:require('./frozen-entry-namespace-v1.json').cases};
function evaluate(api,c){const r=api.createFlowAnalysis([{path:'index.js',content:c.source}]).analyze('index.js');const credentialExport=r.hints.some(h=>h.kind==='credential-export');const passed=c.expected?c.expected==='safe-parsed'?r.status==='parsed'&&!credentialExport:c.expected==='unmodeled'?r.status==='unmodeled':c.expected==='credential-export'?credentialExport:credentialExport||r.status!=='parsed':r.status===c.expectedStatus&&credentialExport===c.expectedCredentialExport;return{status:r.status,credentialExport,gaps:r.gaps,passed};}
const rows=[],totals={};
for(const[id,cases]of Object.entries(groups)){const data=cases.map(c=>({id:c.id,expected:c.expected||{status:c.expectedStatus,credentialExport:c.expectedCredentialExport},baseline:evaluate(baseline,c),candidate:evaluate(candidate,c)}));totals[id]={baselinePassed:data.filter(r=>r.baseline.passed).length,candidatePassed:data.filter(r=>r.candidate.passed).length,total:data.length,skipped:0};rows.push(...data);}
const report={schemaVersion:1,baselineCommit:'41802445ba96443267f4c59bc17fb17df8a20db7',baselineSourceSha256:hash(base+'/src/flow-analysis.js'),candidateSourceSha256:hash(root+'/src/flow-analysis.js'),groups:totals,rows,packageCodeExecution:0,network:0,providerCalls:0,readinessCredit:false};fs.writeFileSync(path.join(__dirname,'baseline-candidate-results-v2.json'),JSON.stringify(report,null,2)+'\n');console.log(totals,report.candidateSourceSha256);
