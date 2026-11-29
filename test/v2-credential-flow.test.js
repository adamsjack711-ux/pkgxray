'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto');
const {auditEvidence}=require('../src/auditor');
const {isSensitiveEnvironmentKey}=require('../src/flow-analysis');
const file=path.join(__dirname,'../benchmark/v2-detection/cases-v1.json');
const bytes=fs.readFileSync(file);const contract=JSON.parse(bytes);
test('credential-flow-v1 frozen source and exact security/coverage outcomes remain intact',()=>{
  assert.equal(crypto.createHash('sha256').update(bytes).digest('hex'),'839ecb35773195f0289fffee371bdb32e7b5c03679113de0a0e6779f669aeb7f');
  assert.equal(contract.cases.length,25);
  for(const c of contract.cases){
    const report=auditEvidence(c.evidence);const categories=report.findings.map(f=>f.category);
    assert.equal(report.verdict,c.expectedVerdict,c.id);
    for(const category of c.requiredCategories)assert.ok(categories.includes(category),`${c.id} missing ${category}`);
    for(const category of c.forbiddenCategories)assert.ok(!categories.includes(category),`${c.id} unexpectedly ${category}`);
  }
});
test('new environment credential spellings require a terminal credential component',()=>{
  for(const key of ['API_KEY','OPENAI_API_KEY','providerApiKey','api-key','SERVICE_AUTHORIZATION','KEY_PASSPHRASE','JWT_PRIVATE_SIGNING_KEY','PRIVATE_ENCRYPTION_KEY','NPM_TOKEN'])assert.equal(isSensitiveEnvironmentKey(key),true,key);
  for(const key of ['PUBLIC_KEY','PUBLIC_SIGNING_KEY','API_KEY_ID','API_KEY_FILE','AUTHORIZATION_MODE','PASSPHRASE_FILE','NODE_ENV','MONKEY','API_KEYBOARD'])assert.equal(isSensitiveEnvironmentKey(key),false,key);
});

test('terminal credential classification stays bounded for long source literals', {timeout:1000},()=>{
  const prefix='x'.repeat(100000);
  for(let i=0;i<20;i++){
    assert.equal(isSensitiveEnvironmentKey(prefix+'_API_KEY'),true);
    assert.equal(isSensitiveEnvironmentKey(prefix+'_API_KEY_ID'),false);
    assert.equal(isSensitiveEnvironmentKey(prefix+'_PUBLIC_KEY'),false);
  }
});
