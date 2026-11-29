#!/usr/bin/env node
'use strict';
// Harmless archived fixture-only controls-removal check. Never edits checkout runtime.
const fs=require('node:fs'),os=require('node:os'),path=require('node:path'),{spawnSync}=require('node:child_process');
const root=path.resolve(__dirname,'../..'),base=fs.mkdtempSync(path.join(os.tmpdir(),'pkgxray-auth-mutants-')),rows=[];
const definitions=[
 ['signature',s=>s.replace('if (!valid) fail("UPDATE_SNAPSHOT_SIGNATURE_INVALID");','if (false) fail("UPDATE_SNAPSHOT_SIGNATURE_INVALID");'),['ACS-015','ACS-016']],
 ['revocation',s=>s.replace('if (trust.revokedSnapshots.includes(identity))','if (false)'),['ACS-020']],
 ['project-bytes',s=>s.split('\n').filter(line=>!line.includes('fail("UPDATE_SNAPSHOT_INPUT_MISMATCH")')).join('\n'),['ACS-027','ACS-028']]
];
try{for(const [name,mutate,expected]of definitions){
 const directory=path.join(base,name);fs.mkdirSync(directory);const archive=spawnSync('git',['-C',root,'archive','HEAD'],{maxBuffer:64*1024*1024});if(archive.status!==0)throw Error('archive failed');const extracted=spawnSync('tar',['-x','-C',directory],{input:archive.stdout});if(extracted.status!==0)throw Error('extract failed');
 const file=path.join(directory,'src/change-snapshot.js'),original=fs.readFileSync(file,'utf8'),changed=mutate(original);if(changed===original)throw Error('mutation did not apply');fs.writeFileSync(file,changed);
 const report=spawnSync(process.execPath,[path.join(root,'benchmark/authenticated-changes-v1/run.js'),directory],{encoding:'utf8',timeout:90000,maxBuffer:8*1024*1024});const data=JSON.parse(report.stdout);const failures=data.rows.filter(r=>!r.passed).map(r=>r.id);const detected=expected.every(id=>failures.includes(id));
 rows.push({name,expectedFailures:expected,actualFailures:failures,detected,total:data.total,passed:data.passed,skipped:data.skipped,runtimeBuildId:data.runtimeBuildId,rows:data.rows});
}}finally{fs.rmSync(base,{recursive:true,force:true});}
console.log(JSON.stringify({schemaVersion:1,total:rows.length,detected:rows.filter(r=>r.detected).length,rows},null,2));process.exitCode=rows.every(r=>r.detected)?0:1;
