'use strict';
const fs=require('node:fs/promises'),path=require('node:path'),crypto=require('node:crypto'),assert=require('node:assert/strict');
const model=require('../../src/npm-composition'),contract=require('./contract.json');
const cases=require('../npm-composition-model-v1/cases-v1.json').cases;
const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
function input(id){return structuredClone(cases.find(c=>c.id===id).input);}
function compose(i){return model.compose({manifestBytes:Buffer.from(JSON.stringify(i.manifest)),lockBytes:Buffer.from(JSON.stringify(i.lock)),memberBytes:Object.fromEntries(Object.entries(i.members).map(([k,v])=>[k,Buffer.from(JSON.stringify(v))])),binFiles:Object.fromEntries(Object.entries(i.binFiles).map(([k,v])=>[k,Buffer.from(v)])),target:i.target,allowedRegistries:['https://registry.fixture']});}
const tests={
 RCM005:()=>{const i=input('CM001');for(const f of ['dependencies','devDependencies','optionalDependencies','peerDependencies','peerDependenciesMeta'])i.manifest[f]={};return compose(i);},
 RCM006:()=>{const i=input('CM001');for(const f of ['devDependencies','optionalDependencies','peerDependencies','peerDependenciesMeta'])i.members['packages/app'][f]={};return compose(i);},
 RCM007:()=>{const i=input('CM010');i.members['packages/app'].bin='cli.js';i.lock.packages['packages/app'].bin={'fixture-app':'cli.js'};return compose(i);},
 RCM008:()=>{const i=input('CM001');i.members['packages/app'].dependencies.leaf='2.0.0';return compose(i);},
 RCM009:()=>{const i=input('CM010');i.members['packages/app'].bin['fixture-cli']='different.js';return compose(i);}
};
(async()=>{assert.deepEqual(process.argv.slice(2,3),['--output']);assert.equal(process.argv.length,4);const output=path.resolve(process.argv[3]);await assert.rejects(fs.lstat(output),{code:'ENOENT'});const rows=[];for(const c of contract.cases){let actual='ALLOW';try{tests[c.id]();}catch(e){actual=e.reason||e.message;}rows.push({id:c.id,expectedReason:c.expectedReason,actualReason:actual,passed:actual===c.expectedReason,skipped:false});}const result={schemaVersion:1,scope:contract.scope,sourceSha256:sha(await fs.readFile(path.resolve(__dirname,'../../src/npm-composition.js'))),contractSha256:sha(await fs.readFile(path.join(__dirname,'contract.json'))),passed:rows.filter(r=>r.passed).length,total:rows.length,skipped:0,rows};await fs.mkdir(path.dirname(output),{recursive:true});await fs.writeFile(output,JSON.stringify(result,null,2)+'\n',{flag:'wx'});console.log(JSON.stringify(result));process.exitCode=result.passed===result.total?0:1;})().catch(e=>{console.error(e);process.exitCode=1;});
