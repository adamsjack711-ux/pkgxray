"use strict";
// These are boundary unit tests with explicit fake root ownership/platform and
// execution. Actual Linux launcher/confinement proof is a separate runner suite.
const test=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),os=require('node:os'),crypto=require('node:crypto');
const adapter=require('../.github/action/protected-pr');
const scannerBuildId=require('../src/artifact').BUILD_ID;
const base='a'.repeat(40),head='b'.repeat(40),digest='c'.repeat(64),controller='d'.repeat(64);
const selected={repositoryId:'fixture/repository',baseCommit:base,headCommit:head};
const decisionIdentity=value=>{const copy={...value};delete copy.decisionSha256;return crypto.createHash('sha256').update(JSON.stringify(copy)).digest('hex');};
const identity={controllerBuildId:()=>controller,decisionIdentity};
function signed(overrides={}){const receipt={schemaVersion:1,reason:'PR_REVIEW_SAFE',verdict:'safe',status:'compared',advisoryOnly:true,installationApproved:false,selection:{...selected},scannerBuildId,controllerBuildId:controller,snapshots:{before:digest,after:digest},inputDigests:{beforeManifest:digest,beforeLock:digest,afterManifest:digest,afterLock:digest},envelopeFileDigests:{before:digest,after:digest},reviewReason:'UPDATE_REVIEW_COMPLETE',...overrides};receipt.decisionSha256=decisionIdentity(receipt);return receipt;}
function fakeStat(file,change={}){return {uid:0,mode:file===adapter.LAUNCHER?0o100755:0o40755,nlink:1,isFile:()=>file===adapter.LAUNCHER,isDirectory:()=>file!==adapter.LAUNCHER,isSymbolicLink:()=>false,...change};}
function trustedFs(){const io=Object.create(fs);const protectedPaths=new Set(['/','/usr','/usr/local','/usr/local/libexec',adapter.LAUNCHER]);io.lstatSync=file=>protectedPaths.has(file)?fakeStat(file):fs.lstatSync(file);return io;}
function fixture(t){const root=fs.mkdtempSync(path.join(os.tmpdir(),'pkgxray-protected-action-'));t.after(()=>fs.rmSync(root,{recursive:true,force:true}));const event=path.join(root,'event.json');const eventBody={repository:{full_name:selected.repositoryId},pull_request:{base:{sha:base,repo:{full_name:selected.repositoryId}},head:{sha:head}}};fs.writeFileSync(event,JSON.stringify(eventBody));return {root,event,eventBody,env:{RUNNER_TEMP:root,GITHUB_EVENT_PATH:event,GITHUB_EVENT_NAME:'pull_request_target',GITHUB_REPOSITORY:selected.repositoryId,GITHUB_OUTPUT:path.join(root,'outputs'),GITHUB_STEP_SUMMARY:path.join(root,'summary')}};}
function receiptAt(f){const reportPath=fs.readFileSync(f.env.GITHUB_OUTPUT,'utf8').match(/^report=(.+)$/m)[1];assert.equal(fs.statSync(reportPath).mode&0o777,0o600);return JSON.parse(fs.readFileSync(reportPath));}
const identities={controllerBuildId:controller,scannerBuildId,decisionIdentity};
test('protected adapter requires SAFE, fully compared, context-bound signed decision identity',()=>{
 assert.equal(adapter.validateReceipt(signed(),0,selected,identities).verdict,'safe');
 for(const patch of [{reason:'PR_UNKNOWN_SAFE'},{status:'partial'},{verdict:'review'},{installationApproved:true},{advisoryOnly:false},{scannerBuildId:digest},{controllerBuildId:digest},{selection:{...selected,headCommit:base}},{snapshots:{before:'bad',after:digest}},{inputDigests:{}},{reviewReason:'UPDATE_EVIDENCE_INCOMPLETE'},{envelopeFileDigests:{before:null,after:null}},{unknown:'PRIVATE_MARKER'},{snapshots:{before:digest+'\n',after:digest}},{envelopeFileDigests:{before:digest+'\n',after:digest}},{inputDigests:{beforeManifest:digest+'\n',beforeLock:digest,afterManifest:digest,afterLock:digest}}])assert.throws(()=>adapter.validateReceipt(signed(patch),0,selected,identities));
 const changed=signed();changed.decisionSha256='0'.repeat(64);assert.throws(()=>adapter.validateReceipt(changed,0,selected,identities));
});
test('trusted launcher rejects every unsafe ancestor, symlink and nonexecutable/shared file',()=>{
 adapter.checkLauncher({lstatSync:file=>fakeStat(file)});
 for(const target of ['/','/usr','/usr/local','/usr/local/libexec',adapter.LAUNCHER])for(const change of [{uid:123},{mode:0o777},{isSymbolicLink:()=>true}])assert.throws(()=>adapter.checkLauncher({lstatSync:file=>fakeStat(file,file===target?change:{})}));
 for(const change of [{mode:0o100644},{nlink:2},{isFile:()=>false}])assert.throws(()=>adapter.checkLauncher({lstatSync:file=>fakeStat(file,file===adapter.LAUNCHER?change:{})}));
});
test('event selection is bounded and bound to trusted repository context',t=>{
 const f=fixture(t);assert.deepEqual(adapter.readEvent(f.env),selected);
 for(const change of [{GITHUB_EVENT_NAME:'pull_request'},{GITHUB_REPOSITORY:'other/repository'},{GITHUB_EVENT_PATH:'relative.json'}])assert.throws(()=>adapter.readEvent({...f.env,...change}));
 for(const mutate of [e=>e.pull_request.base.sha='main',e=>e.pull_request.base.sha=base+'\n',e=>e.pull_request.head.sha=head+'\n',e=>e.pull_request.head.sha='A'.repeat(40),e=>e.pull_request.base.repo.full_name='other/repository',e=>delete e.pull_request]){const body=structuredClone(f.eventBody);mutate(body);fs.writeFileSync(f.event,JSON.stringify(body));assert.throws(()=>adapter.readEvent(f.env));}
 fs.writeFileSync(f.event,' '.repeat(1024*1024+1));assert.throws(()=>adapter.readEvent(f.env));
 fs.writeFileSync(f.event,'{"repository":{},"repository":{}}');assert.throws(()=>adapter.readEvent(f.env));
});
test('fixed launcher gets no args or inherited credentials, NODE, GIT or input environment',t=>{
 const f=fixture(t);let calls=0;
 const status=adapter.runProtected({...f.env,NODE_OPTIONS:'PRIVATE_MARKER',NODE_PATH:'PRIVATE_MARKER',GIT_CONFIG_GLOBAL:'PRIVATE_MARKER',GITHUB_TOKEN:'PRIVATE_MARKER',INPUT_FAIL_ON:'never'},(file,args,opts)=>{calls++;assert.equal(file,adapter.LAUNCHER);assert.deepEqual(args,[]);assert.equal(opts.cwd,'/');assert.equal(opts.shell,false);assert.deepEqual(opts.env,{PATH:'/usr/local/bin:/usr/bin:/bin',HOME:'/tmp',LANG:'C'});assert.deepEqual(opts.stdio,['ignore','pipe','ignore']);return {status:0,stdout:Buffer.from(JSON.stringify(signed()))};},{platform:'linux',fs:trustedFs(),identity});
 assert.equal(status,0);assert.equal(calls,1);assert.equal(receiptAt(f).installationApproved,false);assert.doesNotMatch(fs.readFileSync(f.env.GITHUB_STEP_SUMMARY,'utf8'),/PRIVATE_MARKER/);
});
test('valid review and block always fail regardless of fail-on configuration',t=>{
 for(const [exit,verdict,reason,status]of [[2,'block','PR_REVIEW_BLOCKED','compared'],[3,'review','PR_REVIEW_REQUIRED','compared'],[3,'review','PR_REVIEW_EVIDENCE_INVALID','unavailable'],[3,'review','PR_REVIEW_REQUIRED','partial']]){
  const f=fixture(t);assert.equal(adapter.runProtected({...f.env,'INPUT_FAIL-ON':'block'},()=>({status:exit,stdout:JSON.stringify(signed({verdict,reason,status,reviewReason:'UPDATE_POLICY_WARN'}))}),{platform:'linux',fs:trustedFs(),identity}),1);assert.notEqual(receiptAt(f).verdict,'safe');
 }
});
test('malformed, oversized, unknown, mismatched and command-like stdout cannot clear the Action or leak',t=>{
 for(const result of [{status:0,stdout:'::warning::PRIVATE_MARKER'},{status:0,stdout:'x'.repeat(1024*1024+1)},{status:0,stdout:'{}'},{status:2,stdout:JSON.stringify(signed())},{status:null,error:Error('PRIVATE_MARKER'),stdout:''},{status:0,signal:'SIGTERM',stdout:JSON.stringify(signed())}]){
  const f=fixture(t);assert.equal(adapter.runProtected(f.env,()=>result,{platform:'linux',fs:trustedFs(),identity}),1);assert.equal(receiptAt(f).reason,'PR_ACTION_INVALID');assert.doesNotMatch(fs.readFileSync(f.env.GITHUB_STEP_SUMMARY,'utf8'),/PRIVATE_MARKER/);
 }
});
test('unsupported platform, wrong event and mutually exclusive raw inputs fail before launcher execution',t=>{
 for(const patch of [{INPUT_LOCKFILE:'package-lock.json'},{INPUT_PACKAGE:'example@1.0.0'},{'INPUT_CHANGES-BEFORE':'before.json'},{'INPUT_CHANGES-AFTER':'after.json'},{'INPUT_CHANGES-POLICY':'policy.json'},{GITHUB_EVENT_NAME:'pull_request'}]){const f=fixture(t);assert.equal(adapter.runProtected({...f.env,...patch},()=>assert.fail('must not execute'),{platform:'linux',fs:trustedFs(),identity}),1);}
 const f=fixture(t);assert.equal(adapter.runProtected(f.env,()=>assert.fail('must not execute'),{platform:'darwin',fs:trustedFs(),identity}),1);
});
test('Action dispatch recognizes only explicit protected boolean and preserves raw mode',t=>{
 const {run}=require('../.github/action/run'),f=fixture(t);
 assert.throws(()=>run({...f.env,'INPUT_PROTECTED-PR':'yes'}));
 assert.equal(run({...f.env,'INPUT_PROTECTED-PR':'true',INPUT_PACKAGE:'example@1.0.0'},()=>assert.fail('exclusive input must not execute')),1);
});
