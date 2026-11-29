#!/usr/bin/env node
'use strict';
// Disposable, inert fixture-only control removals. The checkout is never edited.
const fs=require('node:fs'),os=require('node:os'),path=require('node:path'),{spawnSync}=require('node:child_process');
const root=path.resolve(__dirname,'../..'),cache=path.join(os.homedir(),'.cache/pkgxray-protected-pr-mutants');fs.mkdirSync(cache,{recursive:true});const temp=fs.mkdtempSync(path.join(cache,'run-')),rows=[];
const definitions=[
 {name:'readonly-mount-guard',needle:'if(!mounts.some(m=>m.at===root&&m.readOnly)||mounts.some(m=>m.at.startsWith(root+"/")&&!m.readOnly))fail("PR_REVIEW_CONTEXT_INVALID");',replacement:'/* intentional benign fixture mutant: required readonly guard removed */',cases:['PR-012','PR-013','PR-014']},
 {name:'strict-safe-required',needle:'if(compared.status==="compared"&&compared.verdict==="safe"){receipt.reason=',replacement:'if(compared.status==="compared"){receipt.reason=',cases:['PR-005']}
];
try{for(const definition of definitions){
 const directory=path.join(temp,definition.name);fs.mkdirSync(directory,{mode:0o755});const archive=spawnSync('git',['-C',root,'archive','HEAD'],{maxBuffer:64*1024*1024});if(archive.status!==0)throw Error('source archive failed');const extracted=spawnSync('tar',['-x','-C',directory],{input:archive.stdout});if(extracted.status!==0)throw Error('source extract failed');
 const file=path.join(directory,'ci/protected-pr-v1/job.js'),original=fs.readFileSync(file,'utf8');if(original.split(definition.needle).length!==2)throw Error('control not uniquely identified: '+definition.name);fs.writeFileSync(file,original.replace(definition.needle,definition.replacement));
 const observed=[];for(const id of definition.cases){const command=[path.join(root,'benchmark/protected-pr-v1/run.js'),directory,'--case',id,'--output',path.join(root,'validation/protected-pr-v1/mutation-cases',definition.name,id)];const child=spawnSync(process.execPath,command,{encoding:'utf8',timeout:90000,maxBuffer:8*1024*1024});const report=JSON.parse(child.stdout);const row=report.rows[0];observed.push({id,actual:row.actual,testRejected:report.passed===0&&child.status===1,falseSafeObserved:row.actual.exit===0&&row.actual.reason==='PR_REVIEW_SAFE',row});}
 rows.push({name:definition.name,total:observed.length,detected:observed.every(r=>r.testRejected&&r.falseSafeObserved),observed});
}}finally{fs.rmSync(temp,{recursive:true,force:true});}
console.log(JSON.stringify({schemaVersion:1,total:rows.length,detected:rows.filter(r=>r.detected).length,rows},null,2));process.exitCode=rows.every(r=>r.detected)?0:1;
