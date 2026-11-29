"use strict";
const test=require('node:test');const assert=require('node:assert/strict');const fs=require('node:fs');const os=require('node:os');const path=require('node:path');const {spawnSync}=require('node:child_process');
const {compareDependencyChanges}=require('../src/dependency-changes');const {fixtures}=require('../benchmark/update-review-v1/fixtures');const {structural}=require('../benchmark/update-review-v1/assertions');
test('frozen update-review contract preserves verdicts, reasons, graph changes and evidence references',()=>{
  const now=Date.now();const cases=fixtures(now);assert.equal(cases.length,48);
  for(const item of cases){const result=compareDependencyChanges(item.before,item.after,item.policy,{now});assert.equal(result.verdict,item.expected.verdict,item.id);assert.equal(result.reason,item.expected.reason,item.id);assert.equal(structural(item,result),true,item.id);}
});
test('offline changes CLI performs no network, lifecycle execution, staging or mutation and never prints submitted command text',t=>{
  const root=fs.mkdtempSync(path.join(os.tmpdir(),'pkgxray-changes-offline-'));t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
  const item=fixtures().find(c=>c.id==='lifecycle-script-added');item.after.evidence['node_modules/alpha'].manifest.scripts.postinstall='DO_NOT_ECHO_SUBMITTED_SOURCE';
  for(const name of ['before','after','policy'])fs.writeFileSync(path.join(root,name+'.json'),JSON.stringify(item[name]));
  const preload=path.join(root,'no-network.cjs'),network=path.join(root,'network-attempt'),script=path.join(root,'script-ran');
  fs.writeFileSync(preload,`const fail=()=>{require('node:fs').writeFileSync(${JSON.stringify(network)},'attempt');throw Error('network forbidden');};for(const mod of ['node:http','node:https']){const m=require(mod);m.request=fail;m.get=fail;}require('node:net').connect=fail;global.fetch=fail;`);
  fs.writeFileSync(path.join(root,'package.json'),JSON.stringify({scripts:{preinstall:`node -e "require('fs').writeFileSync('${script}','bad')"`}}));
  const before=fs.readdirSync(root).sort();const inputs=['before','after','policy'].map(n=>fs.readFileSync(path.join(root,n+'.json'),'utf8'));
  const result=spawnSync(process.execPath,['--require',preload,path.resolve(__dirname,'../bin/audit.js'),'changes','--before',path.join(root,'before.json'),'--after',path.join(root,'after.json'),'--policy',path.join(root,'policy.json'),'--format','json'],{cwd:root,encoding:'utf8',timeout:15000});
  assert.equal(result.status,3,result.stderr);assert.equal(JSON.parse(result.stdout).installationApproved,false);assert.doesNotMatch(result.stdout,/DO_NOT_ECHO_SUBMITTED_SOURCE/);
  assert.equal(fs.existsSync(network),false);assert.equal(fs.existsSync(script),false);assert.deepEqual(fs.readdirSync(root).sort(),before);
  assert.deepEqual(['before','after','policy'].map(n=>fs.readFileSync(path.join(root,n+'.json'),'utf8')),inputs);
});
test('changes CLI rejects unknown/duplicate arguments and documents non-approval semantics',()=>{
  const cli=path.resolve(__dirname,'../bin/audit.js');
  const help=spawnSync(process.execPath,[cli,'changes','--help'],{encoding:'utf8'});assert.equal(help.status,0);assert.match(help.stdout,/no acquisition or installation approval/);
  for(const args of [['--wat','x'],['--before','a','--before','b'],['--before','a','--after','b','--format','html']]){const r=spawnSync(process.execPath,[cli,'changes',...args],{encoding:'utf8'});assert.notEqual(r.status,0);}
});

test('independent v1.1 root-review cases close added-package, provenance, license and malformed-category false passes',()=>{
  const now=Date.now();for(const item of require('../benchmark/update-review-v1/fixtures-v1.1').cases(now)){
    const result=compareDependencyChanges(item.before,item.after,item.policy,{now});
    assert.equal(result.verdict,item.expected.verdict,item.id);assert.equal(result.reason,item.expected.reason,item.id);
    assert.doesNotMatch(JSON.stringify(result),/DO_NOT_ECHO_SUBMITTED_SOURCE/);
    const markdown=require('../bin/changes').render(result);assert.doesNotMatch(markdown,/DO_NOT_ECHO_SUBMITTED_SOURCE|\u001b/);
  }
});
test('Markdown renderer rejects malformed category fields independently of report validation',()=>{
  const report={verdict:'review',reason:'UPDATE_EVIDENCE_INCOMPLETE',changes:[],facts:[{category:'\u001b[31mDO_NOT_ECHO_SUBMITTED_SOURCE\n',action:'warn',change:'observed',count:1,reference:'after.evidence'}],limitations:[]};
  assert.doesNotMatch(require('../bin/changes').render(report),/DO_NOT_ECHO_SUBMITTED_SOURCE|\u001b/);
});

test('only explicit own policy categories provide actions; prototype names cannot silently clear review',()=>{
  const now=Date.now();for(const item of require('../benchmark/update-review-v1/fixtures-v1.2').cases(now)){
    const result=compareDependencyChanges(item.before,item.after,item.policy,{now});assert.equal(result.verdict,item.expected.verdict,item.id);assert.equal(result.reason,item.expected.reason,item.id);
  }
  const item=require('../benchmark/update-review-v1/fixtures').fixtures(now).find(c=>c.id==='network-finding-added');
  delete item.policy.rules['network-access'];Object.setPrototypeOf(item.policy.rules,{'network-access':'ignore'});
  assert.equal(compareDependencyChanges(item.before,item.after,item.policy,{now}).reason,'UPDATE_POLICY_UNAVAILABLE');
});

test('unmapped well-formed category strings cannot become a submitted-text echo channel',()=>{
  const item=require('../benchmark/update-review-v1/fixtures').fixtures().find(c=>c.id==='unmapped-category');
  item.after.evidence['node_modules/alpha'].outcome.report.findings[0].category='private-marker-do-not-echo';
  const result=compareDependencyChanges(item.before,item.after,item.policy);
  assert.equal(result.verdict,'review');assert.equal(result.reason,'UPDATE_POLICY_UNAVAILABLE');
  assert.doesNotMatch(JSON.stringify(result),/private-marker-do-not-echo/);
  assert.match(result.facts.find(f=>f.change==='introduced').categorySha256,/^[a-f0-9]{64}$/);
});

test('not-observed unmapped categories remain informational without echoing submitted labels',()=>{
  const item=require('../benchmark/update-review-v1/fixtures').fixtures().find(c=>c.id==='finding-not-observed');
  item.before.evidence['node_modules/alpha'].outcome.report.findings[0].category='private-removed-marker-do-not-echo';
  const result=compareDependencyChanges(item.before,item.after,item.policy);
  assert.equal(result.verdict,'safe');assert.equal(result.reason,'UPDATE_REVIEW_COMPLETE');
  assert.doesNotMatch(JSON.stringify(result),/private-removed-marker-do-not-echo/);
  assert.doesNotMatch(require('../bin/changes').render(result),/private-removed-marker-do-not-echo/);
  const fact=result.facts.find(f=>f.change==='not-observed');assert.equal(fact.action,'monitor');assert.match(fact.categorySha256,/^[a-f0-9]{64}$/);
});

test('unsupported platform fields are refused consistently while an unconstrained graph remains supported',()=>{
  const now=Date.now();for(const item of require('../benchmark/update-review-v1/fixtures-v1.3').cases(now)){
    const result=compareDependencyChanges(item.before,item.after,item.policy,{now});assert.equal(result.verdict,item.expected.verdict,item.id);assert.equal(result.reason,item.expected.reason,item.id);
  }
  for(const side of ['before','after'])for(const position of ['manifest','root','package'])for(const field of ['os','cpu','libc'])for(const value of [[],null,['fixture-platform'],'fixture-platform',false,{},undefined]){
    const item=require('../benchmark/update-review-v1/fixtures').fixtures(now).find(c=>c.id==='no-change');
    const target=position==='manifest'?item[side].manifest:position==='root'?item[side].lock.packages['']:item[side].lock.packages['node_modules/alpha'];target[field]=value;
    assert.equal(compareDependencyChanges(item.before,item.after,item.policy,{now}).reason,'UPDATE_INPUT_UNSUPPORTED',`${side}/${position}/${field}/${JSON.stringify(value)}`);
  }
});
