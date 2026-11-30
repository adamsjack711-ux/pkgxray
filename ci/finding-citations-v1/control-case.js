'use strict';
// Mutate JSON data in memory only; never execute submitted fixture strings.
const fs=require('node:fs'),path=require('node:path'),{evidenceFor,checkCase}=require('./recheck-cases');
const root=path.resolve(__dirname,'../..'),fixture=process.argv[2],pop=require('./population-v1.json'),doc=require('./compiler-inputs-v1.json'),run=doc.runs[0],result=JSON.parse(fs.readFileSync(path.join(root,run.directory,'results.json'))),acorn=require('../../src/vendor/acorn/acorn'),options={parse:text=>acorn.parse(text,{ecmaVersion:'latest',sourceType:'module'}),credentialTargets:require('../../src/credential-targets').SUSPICIOUS_READ_TARGETS};
const source=result.rows.find(r=>r.findings.some(f=>fixture==='metadata-type'?f.citation.kind==='fixture-metadata':f.citation.kind==='proven-source-projection'&&f.citation.operationKinds?.length));
if(!source)throw Error('Frozen control fixture unavailable');const row=structuredClone(source),item=pop.cases.find(x=>x.id===row.id),evidence=evidenceFor(item,f=>fs.readFileSync(path.join(root,run.snapshot,'inputs',f))),report=JSON.parse(fs.readFileSync(path.join(root,run.directory,'cases',row.id,'report.json'))),index=row.findings.find(f=>fixture==='metadata-type'?f.citation.kind==='fixture-metadata':f.citation.kind==='proven-source-projection'&&f.citation.operationKinds?.length).findingIndex,finding=report.findings[index];
if(fixture==='false-resolved')row.findings.find(f=>f.findingIndex===index).citation.resolved=false;
else if(fixture==='origin-hash')finding.origin.sourceSha256='0'.repeat(64);
else if(fixture==='origin-span')finding.origin.spans[0].start++;
else if(fixture==='origin-operation')finding.origin.projection.operations[0].kind='INERT_UNSUPPORTED_OPERATION';
else if(fixture==='source-finding')finding.snippet+='INERT_ALTERATION';
else if(fixture==='metadata-type')evidence[row.findings.find(f=>f.findingIndex===index).citation.namespace]='INERT_WRONG_TYPE';
else throw Error('Unknown frozen fixture');
try{checkCase(item,evidence,report,row,options);console.log(JSON.stringify({actual:'accept',fixture,caseId:row.id}));}catch{console.log(JSON.stringify({actual:'reject',fixture,caseId:row.id}));}
