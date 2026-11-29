'use strict';
// Runs the unchanged authenticated-observation contracts on an isolated Linux
// test host. Host source provenance stays separate from unavailable Git data.
const fs=require('node:fs'),os=require('node:os');
if(process.platform!=='linux'||process.getuid()!==10001||JSON.stringify(Object.keys(os.networkInterfaces()))!=='["lo"]')throw Error('Linux fixture boundary absent');
const status=fs.readFileSync('/proc/self/status','utf8'),mounts=fs.readFileSync('/proc/self/mountinfo','utf8');
for(const key of ['CapEff','CapPrm','CapInh','CapBnd','CapAmb'])if(!new RegExp('^'+key+':\\s*0{16}$','m').test(status))throw Error('Capabilities present');
if(!/^NoNewPrivs:\s*1$/m.test(status))throw Error('No-new-privileges absent');
for(const target of ['/','/scanner'])if(!mounts.split('\n').some(l=>{const p=l.split(' ');return p[4]===target&&p[5].split(',').includes('ro');}))throw Error('Writable trusted root');
const a=require('/scanner/benchmark/authenticated-changes-v1/run').run('/scanner');
const b=require('/scanner/benchmark/authenticated-changes-v1/run-v1.1').run('/scanner');
const build=require('/scanner/src/artifact').BUILD_ID;
if(build!==process.env.EXPECTED_BUILD_ID||a.runtimeBuildId!==build||b.runtimeBuildId!==build)throw Error('Source identity mismatch');
const report={schemaVersion:1,scope:'Unprivileged network-none Linux fixture execution, original28+3 authenticated cases; not native OS matrix',sourceCommit:a.sourceCommit,launcherSourceCommit:process.env.LAUNCHER_SOURCE_COMMIT,runtimeBuildId:build,node:process.version,platform:process.platform,uid:process.getuid(),networkInterfaces:Object.keys(os.networkInterfaces()),capabilities:'0000000000000000',noNewPrivileges:true,readOnlySource:true,total:a.total+b.total,passed:a.passed+b.passed,unsupported:a.unsupported+b.unsupported,skipped:a.skipped+b.skipped,contracts:[a.contractSha256,...b.contractSha256s],rows:[...a.rows,...b.rows]};
console.log(JSON.stringify(report,null,2));if(report.total!==31||report.passed!==31||report.skipped!==0)process.exitCode=1;
