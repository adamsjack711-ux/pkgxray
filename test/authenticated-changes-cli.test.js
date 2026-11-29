"use strict";
const test=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const os=require('node:os');
const {spawnSync}=require('node:child_process');
const cli=path.resolve(__dirname,'../bin/audit.js');
function invoke(args){return spawnSync(process.execPath,[cli,'changes',...args],{encoding:'utf8',timeout:15000,env:{...process.env,NODE_OPTIONS:'',NODE_PATH:''}});}
function denied(args){const result=invoke([...args,'--format','json']);assert.equal(result.status,3,result.stderr);assert.equal(result.stderr,'');const report=JSON.parse(result.stdout);assert.equal(report.verdict,'review');assert.equal(report.status,'unavailable');assert.equal(report.advisoryOnly,true);assert.equal(report.installationApproved,false);assert.match(report.reason,/^UPDATE_SNAPSHOT_[A-Z_]+$/);assert.doesNotMatch(result.stdout,/PRIVATE_INPUT_MARKER|ENOENT|stack|\.pem/);return report;}

test('authenticated comparison requires every authenticated flag without raw fallback',()=>{
  const base=['--before','PRIVATE_INPUT_MARKER-before','--after','PRIVATE_INPUT_MARKER-after','--policy','PRIVATE_INPUT_MARKER-policy'];
  const flags=['--trust','--scan-policy','--before-project','--after-project'];
  for(let mask=1;mask<15;mask++){
    const args=[...base];for(let i=0;i<flags.length;i++)if(mask&(1<<i))args.push(flags[i],'PRIVATE_INPUT_MARKER');
    assert.equal(denied(args).reason,'UPDATE_SNAPSHOT_INPUT_INVALID');
  }
});
test('authenticated flags and snapshot command reject unknown, duplicate and missing arguments',()=>{
  for(const args of [
    ['--trust','PRIVATE_INPUT_MARKER','--unknown','PRIVATE_INPUT_MARKER'],
    ['--trust','PRIVATE_INPUT_MARKER','--trust','PRIVATE_INPUT_MARKER'],
    ['--trust'],['snapshot','--input','PRIVATE_INPUT_MARKER'],
    ['snapshot','--project','PRIVATE_INPUT_MARKER','--project','PRIVATE_INPUT_MARKER'],
    ['snapshot','--project'],['snapshot','--outcome','PRIVATE_INPUT_MARKER']
  ])assert.equal(denied(args).reason,'UPDATE_SNAPSHOT_INPUT_INVALID');
});
test('authenticated file errors are structured and redact submitted paths',()=>{
  denied(['--before','PRIVATE_INPUT_MARKER-before','--after','PRIVATE_INPUT_MARKER-after','--policy','PRIVATE_INPUT_MARKER-policy','--trust','PRIVATE_INPUT_MARKER-trust','--scan-policy','PRIVATE_INPUT_MARKER-scan','--before-project','PRIVATE_INPUT_MARKER-before-dir','--after-project','PRIVATE_INPUT_MARKER-after-dir']);
  denied(['snapshot','--project','PRIVATE_INPUT_MARKER','--archives','PRIVATE_INPUT_MARKER','--evidence','PRIVATE_INPUT_MARKER','--scan-policy','PRIVATE_INPUT_MARKER','--policy','PRIVATE_INPUT_MARKER','--key','PRIVATE_INPUT_MARKER.pem','--signer','PRIVATE_INPUT_MARKER','--output','PRIVATE_INPUT_MARKER']);
});
test('raw mode remains read only with existing exact review semantics',t=>{
  const root=fs.mkdtempSync(path.join(os.tmpdir(),'pkgxray-auth-cli-'));t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
  const fixture=require('../benchmark/update-review-v1/fixtures').fixtures().find(x=>x.id==='no-change');
  const args=[];for(const name of ['before','after','policy']){const file=path.join(root,name+'.json');fs.writeFileSync(file,JSON.stringify(fixture[name]));args.push('--'+name,file);}
  const original=fs.readdirSync(root).map(file=>[file,fs.readFileSync(path.join(root,file),'utf8')]);
  const result=invoke([...args,'--format','json']);assert.equal(result.status,0,result.stderr);
  const report=JSON.parse(result.stdout);assert.equal(report.reason,'UPDATE_REVIEW_COMPLETE');assert.equal(report.evidenceAuthenticated,undefined);assert.equal(report.installationApproved,false);
  assert.deepEqual(fs.readdirSync(root).map(file=>[file,fs.readFileSync(path.join(root,file),'utf8')]),original);
});
test('authenticated Markdown wording requires exact authenticated evidence flag',()=>{
  const {render}=require('../bin/changes');const base={verdict:'safe',reason:'UPDATE_REVIEW_COMPLETE',changes:[],facts:[],limitations:[]};
  for(const flag of [undefined,false,'true',1])assert.match(render({...base,evidenceAuthenticated:flag}),/caller-supplied observations/);
  const authenticated=render({...base,evidenceAuthenticated:true});assert.match(authenticated,/authenticated scanner observations/i);assert.doesNotMatch(authenticated,/caller-supplied observations/);assert.match(authenticated,/no installation is approved/i);
});
