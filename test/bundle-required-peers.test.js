"use strict";
const test=require('node:test'),assert=require('node:assert/strict');
const fs=require('node:fs/promises'),os=require('node:os'),path=require('node:path');
const {inputs,policyAt}=require('../src/bundle');
const model='npm-required-peers-v1';
async function fixture(t,kind='ordinary'){
 const dir=await fs.mkdtemp(path.join(os.tmpdir(),'pkgxray-required-peers-'));t.after(()=>fs.rm(dir,{recursive:true,force:true}));
 const manifest={name:'fixture-root',version:'1.0.0',dependencies:{parent:'^1.0.0'}};
 const entry=(name,extra={})=>({version:'1.0.0',resolved:`https://registry.fixture/${name}.tgz`,integrity:`sha512-${Buffer.alloc(64).toString('base64')}`,...extra});
 const lock={lockfileVersion:3,packages:{'':{...manifest},'node_modules/parent':entry('parent',{peerDependencies:{host:'^1.0.0'}}),'node_modules/host':entry('host')}};
 if(kind==='nested'){
  lock.packages['node_modules/parent']=entry('parent',{dependencies:{child:'1.0.0'}});
  lock.packages['node_modules/parent/node_modules/child']=entry('child',{peerDependencies:{host:'^1.0.0'}});
  lock.packages['node_modules/parent/node_modules/host']=entry('host');delete lock.packages['node_modules/host'];
 }
 const write=async()=>{await fs.writeFile(path.join(dir,'package.json'),JSON.stringify(manifest));await fs.writeFile(path.join(dir,'package-lock.json'),JSON.stringify(lock));};
 await write();return {dir,manifest,lock,entry,write,policy:{allowedRegistries:['https://registry.fixture'],dependencyModel:model}};
}
test('required peers need an explicit independent policy capability; legacy default remains refused',async t=>{
 const f=await fixture(t);await assert.rejects(inputs(f.dir,{allowedRegistries:f.policy.allowedRegistries}),{reason:'UNSUPPORTED_INPUT'});
 assert.equal((await inputs(f.dir,f.policy)).packages.length,2);
});
test('a peer resolves in its parent context, never to a private dependency child',async t=>{
 const f=await fixture(t);f.lock.packages['node_modules/parent/node_modules/host']=f.lock.packages['node_modules/host'];delete f.lock.packages['node_modules/host'];await f.write();
 await assert.rejects(inputs(f.dir,f.policy),{reason:'DEPENDENCY_SET_MISMATCH'});
});
test('nearest parent-context peer cannot fall through to a compatible root peer',async t=>{
 const f=await fixture(t,'nested');f.lock.packages['node_modules/parent/node_modules/host'].version='2.0.0';f.lock.packages['node_modules/host']=f.entry('host');await f.write();
 await assert.rejects(inputs(f.dir,f.policy),{reason:'DEPENDENCY_SET_MISMATCH'});
});
test('nested sibling peer and cycles are finite pinned graph edges, without resolution',async t=>{
 const f=await fixture(t,'nested');assert.equal((await inputs(f.dir,f.policy)).packages.length,3);
 f.lock.packages['node_modules/parent/node_modules/host'].peerDependencies={child:'1.0.0'};await f.write();assert.equal((await inputs(f.dir,f.policy)).packages.length,3);
});
test('root peer declarations bind to the root lock entry',async t=>{
 const f=await fixture(t);f.manifest.peerDependencies={host:'^1.0.0'};await f.write();
 await assert.rejects(inputs(f.dir,f.policy),{reason:'DEPENDENCY_SET_MISMATCH'});
 f.lock.packages[''].peerDependencies={host:'^1.0.0'};await f.write();assert.equal((await inputs(f.dir,f.policy)).packages.length,2);
});
test('optional-peer metadata and platform-conditional trees stay unsupported',async t=>{
 const f=await fixture(t);f.lock.packages['node_modules/parent'].peerDependenciesMeta={host:{optional:true}};await f.write();await assert.rejects(inputs(f.dir,f.policy),{reason:'UNSUPPORTED_INPUT'});
 delete f.lock.packages['node_modules/parent'].peerDependenciesMeta;f.lock.packages[''].peerDependenciesMeta={};await f.write();await assert.rejects(inputs(f.dir,f.policy),{reason:'UNSUPPORTED_INPUT'});
 delete f.lock.packages[''].peerDependenciesMeta;f.lock.packages['node_modules/host'].libc=['glibc'];await f.write();await assert.rejects(inputs(f.dir,f.policy),{reason:'UNSUPPORTED_INPUT'});
});
test('policy capability is content-bound and unknown dependency models fail closed',async t=>{
 const f=await fixture(t);const file=path.join(f.dir,'policy.json');const now=Date.now();
 const p={schemaVersion:1,version:'fixture',issuedAt:new Date(now-1000).toISOString(),validUntil:new Date(now+60000).toISOString(),allowedRegistries:f.policy.allowedRegistries,scannerBuilds:[],deniedNames:[],revokedArtifacts:[],approvalMaxAgeSeconds:60,scannerConfig:{policy:'strict'}};
 await fs.writeFile(file,JSON.stringify(p));const legacy=await policyAt(file);
 p.dependencyModel=model;await fs.writeFile(file,JSON.stringify(p));const peers=await policyAt(file);assert.notEqual(peers.contentSha256,legacy.contentSha256);
 p.dependencyModel='future-unimplemented';await fs.writeFile(file,JSON.stringify(p));await assert.rejects(policyAt(file),{reason:'UNSUPPORTED_INPUT'});
});
test('unreachable locked packages are refused before acquiring unrelated artifacts',async t=>{
 const f=await fixture(t);f.lock.packages['node_modules/unreachable']=f.entry('unreachable');await f.write();
 await assert.rejects(inputs(f.dir,f.policy),{reason:'DEPENDENCY_SET_MISMATCH'});
});
test('graph traversal has an explicit edge budget in addition to the package-count bound',async t=>{
 const f=await fixture(t);f.manifest.dependencies={};f.lock.packages={'':f.manifest};
 const hosts=Object.fromEntries(Array.from({length:300},(_,i)=>['host'+i,'1.0.0']));
 for(let i=0;i<80;i++){f.manifest.dependencies['parent'+i]='1.0.0';f.lock.packages['node_modules/parent'+i]=f.entry('parent'+i,{dependencies:hosts});}
 for(const name of Object.keys(hosts))f.lock.packages['node_modules/'+name]=f.entry(name);
 await f.write();await assert.rejects(inputs(f.dir,f.policy),{reason:'UNSUPPORTED_INPUT'});
});
