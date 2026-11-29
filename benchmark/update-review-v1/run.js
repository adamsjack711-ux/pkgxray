#!/usr/bin/env node
"use strict";
const fs=require('node:fs');const os=require('node:os');const path=require('node:path');const crypto=require('node:crypto');const {spawnSync}=require('node:child_process');
const {fixtures}=require('./fixtures');const {structural}=require('./assertions');
function run(root=path.resolve(__dirname,'../..'),now=Date.now()) {
  const sourceCommit=spawnSync('git',['-C',root,'rev-parse','HEAD'],{encoding:'utf8'}).stdout.trim();
  const runtimeBuildId=spawnSync(process.execPath,['-e','console.log(require(process.argv[1]).BUILD_ID)',path.join(root,'src/artifact.js')],{encoding:'utf8'}).stdout.trim();
  const harnessSha256=crypto.createHash('sha256').update(['contract.json','fixtures.js','assertions.js','run.js'].map(name=>fs.readFileSync(path.join(__dirname,name))).reduce((a,b)=>Buffer.concat([a,b]),Buffer.alloc(0))).digest('hex');
  const directory=fs.mkdtempSync(path.join(os.tmpdir(),'pkgxray-update-matrix-'));
  const rows=[];
  const networkFile=path.join(directory,'network-attempt');
  const preload=path.join(directory,'no-network.cjs');
  fs.writeFileSync(preload,`const fail=()=>{require('node:fs').writeFileSync(${JSON.stringify(networkFile)},'attempt');throw Error('network forbidden');};for(const name of ['node:http','node:https']){const m=require(name);m.request=fail;m.get=fail;}require('node:net').connect=fail;global.fetch=fail;`);
  try {for(const item of fixtures(now)) {
    for(const key of ['before','after','policy'])fs.writeFileSync(path.join(directory,key+'.json'),JSON.stringify(item[key]));
    fs.rmSync(networkFile,{force:true});
    const initial=fs.readdirSync(directory).sort();
    const result=spawnSync(process.execPath,['--require',preload,path.join(root,'bin/audit.js'),'changes','--before',path.join(directory,'before.json'),'--after',path.join(directory,'after.json'),'--policy',path.join(directory,'policy.json'),'--format','json'],{cwd:directory,encoding:'utf8',timeout:15000});
    let data;try{data=JSON.parse(result.stdout);}catch{}
    const supported=data?.schemaVersion===1&&typeof data.installationApproved==='boolean';
    const filesystemPass=JSON.stringify(fs.readdirSync(directory).sort())===JSON.stringify(initial)&&['before','after','policy'].every(key=>fs.readFileSync(path.join(directory,key+'.json'),'utf8')===JSON.stringify(item[key]));
    const networkPass=!fs.existsSync(networkFile);
    const structurePassed=supported&&structural(item,data);
    const passed=structurePassed&&filesystemPass&&networkPass&&result.status===item.expected.exitCode&&data.verdict===item.expected.verdict&&data.reason===item.expected.reason&&data.installationApproved===false;
    rows.push({id:item.id,group:item.group,expected:item.expected,actual:{exitCode:result.status,verdict:data?.verdict??null,reason:data?.reason??null,installationApproved:data?.installationApproved??null},supported,structurePassed,filesystemPass,networkPass,passed,skipped:false,stderr:result.stderr.trim().slice(0,300)});
  }}finally{fs.rmSync(directory,{recursive:true,force:true});}
  const digest=crypto.createHash('sha256').update(fs.readFileSync(path.join(__dirname,'contract.json'))).digest('hex');
  return {schemaVersion:1,sourceCommit,runtimeBuildId,harnessSha256,matrixSha256:digest,evaluatedAt:new Date(now).toISOString(),root,total:rows.length,passed:rows.filter(r=>r.passed).length,unsupported:rows.filter(r=>!r.supported).length,skipped:0,rows};
}
if(require.main===module){const result=run(process.argv[2]);process.stdout.write(JSON.stringify(result,null,2)+'\n');process.exitCode=result.passed===result.total?0:1;}
module.exports={run};
