'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs/promises'),path=require('node:path'),os=require('node:os'),crypto=require('node:crypto');
const {verifyInstalled}=require('../src/install');
const {cases}=require('../ci/v2-engineering-evidence-v1/audit-attribution-contract-v1.json');
for(const c of cases)test(c.id+' '+c.fixture,async t=>{
 const root=await fs.mkdtemp(path.join(os.tmpdir(),'pkgxray-file-attribution-'));t.after(()=>fs.rm(root,{recursive:true,force:true}));
 const bytes=Buffer.from('inert approved file\n'),digest=crypto.createHash('sha256').update(bytes).digest('hex');
 const parent={location:'node_modules/parent',entry:{},artifactSha256:'a'.repeat(64),files:new Map([['index.js',digest]])};
 const packages=[parent];await fs.mkdir(path.join(root,parent.location),{recursive:true});
 if(c.id==='EA-FILE-002'){
  await fs.writeFile(path.join(root,parent.location,'index.js'),bytes);
  const child={location:parent.location+'/node_modules/child',entry:{optional:true},artifactSha256:'b'.repeat(64),files:new Map([['index.js',digest]])};
  packages.push(child);await fs.mkdir(path.join(root,child.location),{recursive:true});
 }
 await assert.rejects(()=>verifyInstalled(root,packages,{requireCompleteTree:true}),error=>{assert.equal(error.reason,c.expectedReason);assert.equal(error.artifactDigest,c.expectedDigest);return true;});
});
