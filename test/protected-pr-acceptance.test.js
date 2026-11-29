'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),os=require('node:os'),crypto=require('node:crypto');
const root=path.resolve(__dirname,'..'),directory=path.join(root,'benchmark/protected-pr-v1');
test('protected PR v1 freezes22 distinct cases with four SAFE positives and18 negative outcomes',()=>{
 const bytes=fs.readFileSync(path.join(directory,'contract.json')),digest=fs.readFileSync(path.join(directory,'contract.sha256'),'utf8').split(/\s/)[0],contract=JSON.parse(bytes);
 assert.equal(crypto.createHash('sha256').update(bytes).digest('hex'),digest);assert.equal(contract.cases.length,22);assert.equal(new Set(contract.cases.map(x=>x.id)).size,22);assert.equal(contract.cases.filter(x=>x.expected.exit===0).length,4);
 for(const item of contract.cases){assert.equal(item.command,'node /runner/job.js');assert.equal(item.expected.installationApproved,false);assert.equal(item.expected.networkConnections,0);assert.equal(item.expected.lifecycleExecutions,0);assert.equal(item.baseline.status,'unsupported');assert.ok(item.expected.reason.startsWith('PR_REVIEW_'));}
});
test('trusted fixture preparation preserves independently selected bare Git project bytes without mounted private keys',()=>{
 const {setup,git,hash}=require('../benchmark/protected-pr-v1/fixtures');const contract=require('../benchmark/protected-pr-v1/contract.json');const dir=fs.mkdtempSync(path.join(os.tmpdir(),'pkgxray-pr-fixture-unit-'));
 try{const f=setup(dir,root,contract.cases[0],'f'.repeat(64));
  for(const [commit,project]of[[f.selection.baseCommit,'before'],[f.selection.headCommit,'after']]){
   assert.match(commit,/^[a-f0-9]{40}$/);for(const [name,suffix]of[['package.json','ManifestSha256'],['package-lock.json','LockfileSha256']]){const r=require('node:child_process').spawnSync('git',['--git-dir',f.repository,'cat-file','blob',`${commit}:${name}`]);assert.equal(r.status,0);assert.equal(hash(r.stdout),f.expectedInputs[project+suffix]);}
  }
  assert.deepEqual(fs.readdirSync(f.inputs).sort(),['after.json','before.json']);assert.ok(!fs.existsSync(path.join(f.operator,'signing.key')));assert.equal(f.preparationNetworkAbsent,true);assert.equal(fs.existsSync(path.join(dir,'preparation/before/LIFECYCLE_RAN')),false);assert.equal(fs.readFileSync(path.join(f.repository,'node_modules/PREVIOUS_INSTALL'),'utf8'),'inert preexisting bytes');
 }finally{fs.rmSync(dir,{recursive:true,force:true});}
});
test('protected PR supplementary unexpected mount case remains separately frozen',()=>{
 const bytes=fs.readFileSync(path.join(directory,'contract-v1.1.json')),expected=fs.readFileSync(path.join(directory,'contract-v1.1.sha256'),'utf8').split(/\s/)[0];assert.equal(crypto.createHash('sha256').update(bytes).digest('hex'),expected);const c=JSON.parse(bytes);assert.equal(c.cases.length,1);assert.equal(c.cases[0].id,'PR-023');assert.equal(c.cases[0].expected.reason,'PR_REVIEW_CONTEXT_INVALID');assert.equal(c.cases[0].expected.exit,3);
});
