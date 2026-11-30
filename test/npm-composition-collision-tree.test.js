'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs/promises'),path=require('node:path'),os=require('node:os'),vm=require('node:vm');
const model=require('../src/npm-composition'),F=require('../src/transaction-fs'),tree=require('../src/npm-composition-stage');
const createRequire=require('node:module').createRequire;
async function fixture(t,target){
 const stage=await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(),'tree-collision-')));t.after(()=>fs.rm(stage,{recursive:true,force:true}));
 const d=structuredClone(require('../ci/npm-composition-model-v1/cases-v1.json').cases.find(c=>c.id==='CM010').input),manifestBytes=Buffer.from(JSON.stringify(d.manifest)),lockBytes=Buffer.from(JSON.stringify(d.lock));
 const memberBytes=Object.fromEntries(Object.entries(d.members).map(([p,m])=>[p,Buffer.from(JSON.stringify(m))]));
 const composition=model.compose({manifestBytes,lockBytes,memberBytes,binFiles:d.binFiles,target:d.target,allowedRegistries:['https://registry.fixture']});
 async function write(p,b){await fs.mkdir(path.dirname(path.join(stage,p)),{recursive:true});await fs.writeFile(path.join(stage,p),b);}
 await write('package.json',manifestBytes);await write('package-lock.json',lockBytes);for(const [p,b]of Object.entries(memberBytes))await write(p+'/package.json',b);for(const [p,b]of Object.entries(d.binFiles))await write(p,b);
 const extra=Buffer.from('// INERT ROOT BIN; NEVER EXECUTED\n');await write('root-cli.js',extra);
 composition.firstPartyBins.push({command:'fixture-cli',path:'root-cli.js',sha256:F.sha(extra)});composition.inputs.push({path:'root-cli.js',sha256:F.sha(extra),kind:'first-party-bin'});
 const p=composition.registry[0],packageBytes=Buffer.from(JSON.stringify({name:p.name,version:p.version}));await write(p.location+'/package.json',packageBytes);
 const archive=Buffer.from('INERT MOCK ARCHIVE'),sha256=F.sha(archive);await write('fixture.archive',archive);
 await fs.symlink('../packages/app',path.join(stage,'node_modules/fixture-app'));await fs.mkdir(path.join(stage,'node_modules/.bin'));await fs.symlink(target==='firstparty-root'?'../../root-cli.js':'../fixture-app/cli.js',path.join(stage,'node_modules/.bin/fixture-cli'));
 return {stage,prepared:{stage,input:{composition},rewrittenLockSha256:F.sha(lockBytes),archives:[{location:p.location,path:path.join(stage,'fixture.archive'),sha256}]},packages:[{...p,artifactSha256:sha256,files:new Map([['package.json',F.sha(packageBytes)]])}]};
}
for(const [id,target]of [['PTC001','firstparty-member'],['PTC002','firstparty-root']])test(id+' independent verifier rejects either ambiguous winner',async t=>{const f=await fixture(t,target);await assert.rejects(tree.verifyTree(f.stage,f.prepared,f.packages),{reason:'WORKSPACE_BIN_COLLISION'});});
test('PTC001/2 removal sensitivity: copied verifier without guard accepts both ambiguous winners',async t=>{
 const filename=path.join(__dirname,'../src/npm-composition-stage.js'),original=await fs.readFile(filename,'utf8'),guard="if(commands.has(link)&&!commands.get(link).targets.has(target))fail('WORKSPACE_BIN_COLLISION',digest);";assert.equal(original.split(guard).length,2);
 const module={exports:{}};vm.runInNewContext('(function(require,module,exports){'+original.replace(guard,'')+'\n})',{Buffer,Map,Set})(createRequire(filename),module,module.exports);
 for(const target of ['firstparty-member','firstparty-root']){const f=await fixture(t,target);const accepted=await module.exports.verifyTree(f.stage,f.prepared,f.packages);assert.equal(accepted.reason,'TREE_VALID');}
});
