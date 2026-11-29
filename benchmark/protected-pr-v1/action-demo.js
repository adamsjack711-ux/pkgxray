#!/usr/bin/env node
"use strict";
// Real fixed-launcher adapter validation inside disposable Linux containers.
const fs=require("node:fs"),path=require("node:path"),os=require("node:os"),{spawnSync}=require("node:child_process");
const {setup,write,treeDigest}=(()=>{const f=require("./fixtures");return{...f,write:(p,v)=>fs.writeFileSync(p,JSON.stringify(v,null,2)+"\n")};})();
const {controllerBuildId}=require("../../ci/protected-pr-v1/identity"),contract=require("./action-contract.json");
function run(output){
 const root=path.resolve(__dirname,"../.."),cache=path.join(os.homedir(),".cache/pkgxray-protected-pr");fs.mkdirSync(cache,{recursive:true});const temporary=fs.mkdtempSync(path.join(cache,"action-"));const controller=controllerBuildId(root),rows=[];
 const image=spawnSync("docker",["image","inspect","pkgxray-protected-pr:local","--format","{{.Id}}"],{encoding:"utf8"}).stdout?.trim();if(!/^sha256:[a-f0-9]{64}$/.test(image||""))throw Error("Required prepared image unavailable");
 try{for(const item of contract.cases){
  const f=setup(path.join(temporary,item.id),root,{fixture:item.fixture},controller);
  const event={repository:{full_name:"fixture/repo"},pull_request:{base:{sha:f.selection.baseCommit,repo:{full_name:"fixture/repo"}},head:{sha:f.selection.headCommit}}};
  if(item.eventMutation==="head-mismatch")event.pull_request.head.sha="f".repeat(40);
  if(item.eventMutation==="repository-mismatch")event.repository.full_name="different/repository";
  if(item.eventMutation==="controller-mismatch"){const s=JSON.parse(fs.readFileSync(path.join(f.operator,"selection.json")));s.controllerBuildId="0".repeat(64);write(path.join(f.operator,"selection.json"),s);}
  write(path.join(f.operator,"event.json"),event);
  const initial={operator:treeDigest(f.operator),repository:treeDigest(f.repository),inputs:treeDigest(f.inputs)};
  const program="const fs=require('node:fs');const action=require('/scanner/.github/action/run.js');let code=action.run(process.env);const lines=fs.readFileSync('/output/action-outputs.txt','utf8').trim().split('\\n');const file=lines.find(x=>x.startsWith('report=')).slice(7);fs.copyFileSync(file,'/output/action-report.json');fs.chmodSync('/output/action-report.json',0o600);process.exitCode=code;";
  const env={"INPUT_PROTECTED-PR":"true","INPUT_FAIL-ON":"block",GITHUB_EVENT_NAME:item.eventMutation==="wrong-event"?"pull_request":"pull_request_target",GITHUB_REPOSITORY:"fixture/repo",GITHUB_EVENT_PATH:"/operator/event.json",RUNNER_TEMP:"/tmp",GITHUB_OUTPUT:"/output/action-outputs.txt",GITHUB_STEP_SUMMARY:"/output/action-summary.md"};
  if(item.eventMutation==="invalid-input-mode")env.INPUT_PACKAGE="alpha@1.0.0";
  const mounts=[["scanner",root],["runner",path.join(root,"ci/protected-pr-v1")],["operator",f.operator],["repository",f.repository],["inputs",f.inputs]];
  const args=["run","--rm","--network","none","--user",`${process.platform==="linux"&&process.getuid?.()>0?process.getuid():10001}:${process.platform==="linux"&&process.getgid?.()>0?process.getgid():10001}`,"--cap-drop","ALL","--security-opt","no-new-privileges","--read-only","--pids-limit","128","--memory","512m","--tmpfs","/tmp:rw,noexec,nosuid,size=64m,uid=10001,gid=10001,mode=0700",...mounts.flatMap(([name,source])=>["--mount",`type=bind,source=${source},target=/${name},readonly`]),"--mount",`type=bind,source=${f.output},target=/output`,...Object.entries(env).flatMap(([k,v])=>["--env",k+"="+v]),"--entrypoint","/usr/bin/strace",image,"-e","trace=network,execve","-o","/output/action-parent.trace","/usr/local/bin/node","-e",program];
  const result=spawnSync("docker",args,{encoding:"utf8",timeout:60000,maxBuffer:2*1024*1024});let report;try{report=JSON.parse(fs.readFileSync(path.join(f.output,"action-report.json")));}catch{}
  const launched=fs.existsSync(path.join(f.output,"result.json")),inputUnchanged=Object.entries(initial).every(([name,digest])=>treeDigest(f[name])===digest);
  const traces=["network.trace","action-parent.trace"].filter(name=>fs.existsSync(path.join(f.output,name))).map(name=>fs.readFileSync(path.join(f.output,name),"utf8")).join("\n");
  const inet=traces.split("\n").filter(line=>/AF_INET/.test(line)&&/connect\(|sendto\(|sendmsg\(|sendmmsg\(/.test(line)).length;
  const lifecycleAbsent=!fs.existsSync(path.join(f.output,"ROOT_LIFECYCLE_RAN")),hooksAbsent=!["GIT_CONFIG_RAN","GIT_ALIAS_RAN","GIT_HOOK_RAN"].some(name=>fs.existsSync(path.join(f.output,name)));
  const fieldsMatch=report?.reason===item.expectedReason&&report?.installationApproved===false&&report?.advisoryOnly===true;
  const passed=result.status===item.expectedExit&&fieldsMatch&&launched===item.childExpected&&inputUnchanged&&lifecycleAbsent&&hooksAbsent&&inet===0;
  rows.push({id:item.id,expected:item,actualExit:result.status,reason:report?.reason??null,passed,skipped:false,launched,inputUnchanged,lifecycleAbsent,hooksAbsent,inetAttempts:inet,stdout:result.stdout,stderr:result.stderr,report:report??null});
  if(output){const destination=path.join(output,item.id);fs.mkdirSync(destination,{recursive:true});for(const name of["action-report.json","result.json","network.trace","action-parent.trace","action-summary.md","action-outputs.txt"])if(fs.existsSync(path.join(f.output,name)))fs.copyFileSync(path.join(f.output,name),path.join(destination,name));}
 }}finally{fs.rmSync(temporary,{recursive:true,force:true});}
 return{schemaVersion:1,scope:"Local Linux container adapter proof with simulated trusted GitHub event; no hosted deployment or server event authenticity claim",contractId:contract.contractId,imageId:image,controllerBuildId:controller,controllerStable:controllerBuildId(path.resolve(__dirname,"../.."))===controller,total:rows.length,passed:rows.filter(r=>r.passed).length,skipped:0,rows};
}
if(require.main===module){const result=run(process.argv[2]&&path.resolve(process.argv[2]));console.log(JSON.stringify(result,null,2));process.exitCode=result.passed===result.total?0:1;}
module.exports={run};
