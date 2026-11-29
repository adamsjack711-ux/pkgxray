'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),os=require('node:os'),crypto=require('node:crypto'),{spawnSync}=require('node:child_process');
const root=path.resolve(__dirname,'..'),dir=path.join(root,'benchmark/trusted-preparation-v1');
test('trusted preparation freezes20 cases with five creations and15 refusals',()=>{
 const bytes=fs.readFileSync(path.join(dir,'contract.json')),digest=fs.readFileSync(path.join(dir,'contract.sha256'),'utf8').split(/\s/)[0],c=JSON.parse(bytes);assert.equal(crypto.createHash('sha256').update(bytes).digest('hex'),digest);assert.equal(c.cases.length,20);assert.equal(new Set(c.cases.map(x=>x.id)).size,20);assert.equal(c.cases.filter(x=>x.expected.prepareExit===0).length,5);assert.equal(c.publicFiles.length,7);
 for(const x of c.cases){assert.equal(x.baseline.status,'unsupported');assert.equal(x.expected.installationApproved,false);assert.equal(x.expected.privateMaterialPublished,false);assert.equal(x.expected.networkConnections,0);assert.equal(x.expected.lifecycleExecutions,0);}
});
test('trusted preparation fixtures have portable tar bytes and private input key permissions',()=>{
 const {setup}=require('../benchmark/trusted-preparation-v1/fixtures'),directory=fs.mkdtempSync(path.join(os.tmpdir(),'pkgxray-preparation-fixture-'));
 try{const f=setup(directory,root,require('../benchmark/trusted-preparation-v1/contract.json').cases[0],'f'.repeat(64));const key=path.join(f.source,'private/signing.key');assert.equal(fs.statSync(key).mode&0o777,0o600);assert.equal(fs.statSync(f.publish).mode&0o777,0o700);assert.equal(fs.existsSync(f.output),false);const index=JSON.parse(fs.readFileSync(path.join(f.source,'artifacts/before.json')));const archive=path.join(f.source,'artifacts',index['node_modules/alpha']);const tar=spawnSync('tar',['-tzf',archive],{encoding:'utf8'});assert.equal(tar.status,0);assert.deepEqual(tar.stdout.trim().split('\n').sort(),['package/index.js','package/lifecycle-marker.js','package/package.json']);assert.deepEqual(Object.keys(f.plan).sort(),['schemaVersion','repositoryId','baseCommit','headCommit','signerId','scannerBuildId','controllerBuildId','preparerBuildId'].sort());
 }finally{fs.rmSync(directory,{recursive:true,force:true});}
});
