'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs/promises'),os=require('node:os'),path=require('node:path');
const {inputs,policyAt}=require('../src/bundle');
const MODEL='npm-complete-optionals-v1';
const entry=(name,extra={})=>({version:'1.0.0',resolved:`https://registry.fixture/${name}.tgz`,integrity:'sha512-'+Buffer.alloc(64).toString('base64'),...extra});
async function fixture(t,manifest,nodes){const dir=await fs.mkdtemp(path.join(os.tmpdir(),'pkgxray-complete-optionals-'));t.after(()=>fs.rm(dir,{recursive:true,force:true}));const lock={lockfileVersion:3,packages:{'':structuredClone(manifest),...nodes}};const write=async()=>{await fs.writeFile(path.join(dir,'package.json'),JSON.stringify(manifest));await fs.writeFile(path.join(dir,'package-lock.json'),JSON.stringify(lock));};await write();return{dir,manifest,lock,write,policy:{allowedRegistries:['https://registry.fixture'],dependencyModel:MODEL}};}
test('optional parent and its normal child are both selected and retain their original optional flags',async t=>{
 const f=await fixture(t,{optionalDependencies:{parent:'1.0.0'}},{'node_modules/parent':entry('parent',{optional:true,dependencies:{child:'1.0.0'}}),'node_modules/child':entry('child',{optional:true})});
 const result=await inputs(f.dir,f.policy);assert.equal(result.packages.length,2);assert.equal(result.packages.every(p=>p.entry.optional===true),true);
 delete f.lock.packages['node_modules/child'];await f.write();await assert.rejects(inputs(f.dir,f.policy),{reason:'DEPENDENCY_SET_MISMATCH'});
});
test('optional descendants of a dev dependency carry both dev and optional without a redundant devOptional',async t=>{
 const f=await fixture(t,{devDependencies:{tool:'1.0.0'}},{'node_modules/tool':entry('tool',{dev:true,optionalDependencies:{child:'1.0.0'}}),'node_modules/child':entry('child',{dev:true,optional:true})});assert.equal((await inputs(f.dir,f.policy)).packages.length,2);
 f.lock.packages['node_modules/child'].devOptional=true;await f.write();await assert.rejects(inputs(f.dir,f.policy),{reason:'DEPENDENCY_SET_MISMATCH'});
});
test('a shared dev and optional node has devOptional; a production path clears all three markers',async t=>{
 const f=await fixture(t,{devDependencies:{leaf:'1.0.0'},optionalDependencies:{parent:'1.0.0'}},{'node_modules/parent':entry('parent',{optional:true,dependencies:{leaf:'1.0.0'}}),'node_modules/leaf':entry('leaf',{devOptional:true})});assert.equal((await inputs(f.dir,f.policy)).packages.length,2);
 f.manifest.dependencies={bridge:'1.0.0'};f.lock.packages['']=structuredClone(f.manifest);f.lock.packages['node_modules/bridge']=entry('bridge',{dependencies:{leaf:'1.0.0'}});await f.write();await assert.rejects(inputs(f.dir,f.policy),{reason:'DEPENDENCY_SET_MISMATCH'});
 delete f.lock.packages['node_modules/leaf'].devOptional;await f.write();assert.equal((await inputs(f.dir,f.policy)).packages.length,3);
});
test('same-name dependency and dev declarations preserve existing npm dev-edge precedence',async t=>{
 const f=await fixture(t,{dependencies:{leaf:'^1.0.0'},devDependencies:{leaf:'^2.0.0'}},{'node_modules/leaf':entry('leaf',{version:'2.0.0',dev:true})});assert.equal((await inputs(f.dir,f.policy)).packages.length,1);
 f.lock.packages['node_modules/leaf'].dev=false;await f.write();await assert.rejects(inputs(f.dir,f.policy),{reason:'DEPENDENCY_SET_MISMATCH'});
});
test('nested scoped optional cycle resolves nearest locations without consuming a different hoisted version',async t=>{
 const f=await fixture(t,{dependencies:{'@fixture/leaf':'2.0.0'},optionalDependencies:{'@fixture/parent':'1.0.0'}},{'node_modules/@fixture/leaf':entry('leaf',{version:'2.0.0'}),'node_modules/@fixture/parent':entry('parent',{optional:true,dependencies:{'@fixture/leaf':'1.0.0'}}),'node_modules/@fixture/parent/node_modules/@fixture/leaf':entry('leaf',{optional:true,dependencies:{'@fixture/parent':'1.0.0'}})});assert.equal((await inputs(f.dir,f.policy)).packages.length,3);
 f.lock.packages['node_modules/@fixture/parent/node_modules/@fixture/leaf'].version='3.0.0';await f.write();await assert.rejects(inputs(f.dir,f.policy),{reason:'DEPENDENCY_SET_MISMATCH'});
});
test('only optional overlaps are refused; flags must be booleans and match graph roles',async t=>{
 const f=await fixture(t,{optionalDependencies:{leaf:'1.0.0'}},{'node_modules/leaf':entry('leaf',{optional:true})});
 f.lock.packages['node_modules/leaf'].optional='true';await f.write();await assert.rejects(inputs(f.dir,f.policy),{reason:'UNSUPPORTED_INPUT'});
 f.lock.packages['node_modules/leaf'].optional=false;await f.write();await assert.rejects(inputs(f.dir,f.policy),{reason:'DEPENDENCY_SET_MISMATCH'});
 f.lock.packages['node_modules/leaf'].optional=true;f.manifest.dependencies={leaf:'1.0.0'};f.lock.packages['']=structuredClone(f.manifest);await f.write();await assert.rejects(inputs(f.dir,f.policy),{reason:'UNSUPPORTED_INPUT'});
 delete f.manifest.dependencies;f.manifest.devDependencies={leaf:'1.0.0'};f.lock.packages['']=structuredClone(f.manifest);await f.write();await assert.rejects(inputs(f.dir,f.policy),{reason:'UNSUPPORTED_INPUT'});
});
test('complete optionals are explicit and policy-content bound without changing legacy refusals',async t=>{
 const f=await fixture(t,{optionalDependencies:{leaf:'1.0.0'}},{'node_modules/leaf':entry('leaf',{optional:true})});await assert.rejects(inputs(f.dir,{allowedRegistries:f.policy.allowedRegistries}),{reason:'UNSUPPORTED_INPUT'});await assert.rejects(inputs(f.dir,{...f.policy,dependencyModel:'npm-required-peers-v1'}),{reason:'UNSUPPORTED_INPUT'});
 const now=Date.now(),file=path.join(f.dir,'policy.json'),p={schemaVersion:1,version:'fixture',issuedAt:new Date(now-1000).toISOString(),validUntil:new Date(now+60000).toISOString(),allowedRegistries:f.policy.allowedRegistries,scannerBuilds:[],deniedNames:[],revokedArtifacts:[],approvalMaxAgeSeconds:60,scannerConfig:{policy:'strict'}};await fs.writeFile(file,JSON.stringify(p));const old=await policyAt(file);p.dependencyModel=MODEL;await fs.writeFile(file,JSON.stringify(p));assert.notEqual((await policyAt(file)).contentSha256,old.contentSha256);
});
