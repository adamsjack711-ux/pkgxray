'use strict';
const fs=require('node:fs/promises'),path=require('node:path'),crypto=require('node:crypto'),assert=require('node:assert/strict');
const model=require('../../src/npm-composition');
const contract=require('./contract.json');
const cases=require('../npm-composition-model-v1/cases-v1.json').cases;
const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
const leaf={name:'leaf',version:'1.0.0',entry:{version:'1.0.0'}};
const tests={
 RCM001:()=>model.assertArchive(leaf,{name:'leaf',version:'1.0.0',dependencies:{},optionalDependencies:{},peerDependencies:{},peerDependenciesMeta:{}}),
 RCM002:()=>{const input=structuredClone(cases.find(c=>c.id==='CM001').input);input.lock.packages['node_modules/not-present/node_modules/fixture-app']={resolved:'packages/app',link:true};return model.compose({manifestBytes:Buffer.from(JSON.stringify(input.manifest)),lockBytes:Buffer.from(JSON.stringify(input.lock)),memberBytes:Object.fromEntries(Object.entries(input.members).map(([k,v])=>[k,Buffer.from(JSON.stringify(v))])),binFiles:Object.fromEntries(Object.entries(input.binFiles).map(([k,v])=>[k,Buffer.from(v)])),target:input.target,allowedRegistries:['https://registry.fixture']});},
 RCM003:()=>model.assertArchive({...leaf,entry:{...leaf.entry,bin:{leaf:'good.js'}}},{name:'leaf',version:'1.0.0',bin:{leaf:'other.js'}}),
 RCM004:()=>model.assertArchive({...leaf,entry:{...leaf.entry,bin:{leaf:'cli.js'}}},{name:'leaf',version:'1.0.0',bin:'cli.js'})
};
(async()=>{assert.deepEqual(process.argv.slice(2,3),['--output']);assert.equal(process.argv.length,4);const output=path.resolve(process.argv[3]);await assert.rejects(fs.lstat(output),{code:'ENOENT'});const rows=[];for(const c of contract.cases){let actual='ALLOW';try{tests[c.id]();}catch(e){actual=e.reason||e.message;}rows.push({id:c.id,expectedReason:c.expectedReason,actualReason:actual,passed:actual===c.expectedReason,skipped:false});}const source=path.resolve(__dirname,'../../src/npm-composition.js');const result={schemaVersion:1,scope:contract.scope,sourceSha256:sha(await fs.readFile(source)),contractSha256:sha(await fs.readFile(path.join(__dirname,'contract.json'))),passed:rows.filter(r=>r.passed).length,total:rows.length,skipped:0,rows};await fs.mkdir(path.dirname(output),{recursive:true});await fs.writeFile(output,JSON.stringify(result,null,2)+'\n',{flag:'wx'});console.log(JSON.stringify(result));process.exitCode=result.passed===result.total?0:1;})().catch(e=>{console.error(e);process.exitCode=1;});
