#!/usr/bin/env node
"use strict";
const fs=require('node:fs');const os=require('node:os');const path=require('node:path');const crypto=require('node:crypto');const {spawnSync}=require('node:child_process');
const {fixtures}=require('./fixtures');const {structural}=require('./assertions');
function run(root=path.resolve(__dirname,'../..'),now=Date.now()) {
  const directory=fs.mkdtempSync(path.join(os.tmpdir(),'pkgxray-update-matrix-'));
  const rows=[];
  try {for(const item of fixtures(now)) {
    for(const key of ['before','after','policy'])fs.writeFileSync(path.join(directory,key+'.json'),JSON.stringify(item[key]));
    const result=spawnSync(process.execPath,[path.join(root,'bin/audit.js'),'changes','--before',path.join(directory,'before.json'),'--after',path.join(directory,'after.json'),'--policy',path.join(directory,'policy.json'),'--format','json'],{cwd:directory,encoding:'utf8',timeout:15000});
    let data;try{data=JSON.parse(result.stdout);}catch{}
    const supported=data?.schemaVersion===1&&typeof data.installationApproved==='boolean';
    const structurePassed=supported&&structural(item,data);
    const passed=structurePassed&&result.status===item.expected.exitCode&&data.verdict===item.expected.verdict&&data.reason===item.expected.reason&&data.installationApproved===false;
    rows.push({id:item.id,group:item.group,expected:item.expected,actual:{exitCode:result.status,verdict:data?.verdict??null,reason:data?.reason??null,installationApproved:data?.installationApproved??null},supported,structurePassed,passed,skipped:false,stderr:result.stderr.trim().slice(0,300)});
  }}finally{fs.rmSync(directory,{recursive:true,force:true});}
  const digest=crypto.createHash('sha256').update(fs.readFileSync(path.join(__dirname,'contract.json'))).digest('hex');
  return {schemaVersion:1,matrixSha256:digest,evaluatedAt:new Date(now).toISOString(),root,total:rows.length,passed:rows.filter(r=>r.passed).length,unsupported:rows.filter(r=>!r.supported).length,skipped:0,rows};
}
if(require.main===module){const result=run(process.argv[2]);process.stdout.write(JSON.stringify(result,null,2)+'\n');process.exitCode=result.passed===result.total?0:1;}
module.exports={run};
