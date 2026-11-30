'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const model=require('../src/npm-composition');
const corpus=require('../ci/npm-composition-model-v1/cases-v1.json').cases;
function fixture(id){return structuredClone(corpus.find(c=>c.id===id).input);}
function compose(d){return model.compose({manifestBytes:Buffer.from(JSON.stringify(d.manifest)),lockBytes:Buffer.from(JSON.stringify(d.lock)),memberBytes:Object.fromEntries(Object.entries(d.members).map(([p,m])=>[p,Buffer.from(JSON.stringify(m))])),binFiles:d.binFiles,target:d.target,allowedRegistries:['https://registry.fixture']});}
test('PW006 ambiguous firstparty command refuses before staging',()=>{const d=fixture('CM010');d.manifest.bin={'fixture-cli':'root-cli.js'};d.lock.packages[''].bin={...d.manifest.bin};d.binFiles['root-cli.js']='// INERT ROOT\n';assert.throws(()=>compose(d),{reason:'WORKSPACE_BIN_COLLISION'});});
test('PW007 registry and firstparty same-namespace command refuses',()=>{const d=fixture('CM010');d.lock.packages['node_modules/leaf'].bin={'fixture-cli':'leaf-cli.js'};assert.throws(()=>compose(d),{reason:'WORKSPACE_BIN_COLLISION'});});
test('PW008 distinct nested bin namespaces remain valid',()=>{const d=fixture('CM002');for(const p of ['node_modules/leaf','packages/app/node_modules/leaf'])d.lock.packages[p].bin={'fixture-cli':'cli.js'};const c=compose(d);assert.deepEqual(c.selected,['node_modules/leaf','packages/app/node_modules/leaf']);});
