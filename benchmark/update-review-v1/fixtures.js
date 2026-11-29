"use strict";
const crypto = require("node:crypto");
const contract = require("./contract.json");
const clone = value => JSON.parse(JSON.stringify(value));
const integrity = text => `sha512-${crypto.createHash("sha512").update(text).digest("base64")}`;
function outcome(findings = []) { return { report:{findings}, assessment:{ engine:{buildId:"fixture-engine"},policySha256:"fixture-policy",
  checks:{source:"completed",vulnerabilities:"completed"},authorization:{behavioralCoverage:"completed",mandatoryHoldReasons:[]} } }; }
function entry(name,version="1.0.0",dependencies) { return {version,resolved:`https://registry.npmjs.org/${name}/-/${name.split('/').at(-1)}-${version}.tgz`,integrity:integrity(name+version),...(dependencies?{dependencies}:{})}; }
function snapshot(packages={"node_modules/alpha":entry("alpha")},dependencies={alpha:"^1.0.0"},devDependencies,now=Date.now()) {
  const manifest={name:"inert-project",version:"1.0.0",dependencies,...(devDependencies?{devDependencies}:{})};
  const result={schemaVersion:1,manifest,lock:{name:manifest.name,lockfileVersion:3,packages:{"":clone(manifest),...clone(packages)}},evidence:{}};
  for(const [location,pkg] of Object.entries(packages)) {
    const name=pkg.name||location.split('node_modules/').at(-1);
    result.evidence[location]={binding:{name,version:pkg.version,integrity:pkg.integrity},observedAt:new Date(now-60000).toISOString(),validUntil:new Date(now+86400000).toISOString(),
      manifest:{scripts:{},license:"MIT",maintainers:["fixture-maintainer"],provenance:{status:"verified",repository:"https://github.com/example/fixture"}},outcome:outcome()};
  }
  return result;
}
function policy() { return {schemaVersion:1,allowedRegistries:["https://registry.npmjs.org","https://mirror.example.invalid"],requiredEvidence:["source","vulnerabilities"],rules:{
  "dependency-added":"monitor","dependency-removed":"monitor","dependency-updated":"monitor","dependency-source-change":"warn","dependency-integrity-change":"block",
  "lifecycle-script-change":"warn","license-change":"warn","ownership-change":"warn","provenance-change":"warn","network-access":"warn","credential-access":"block","install-hook":"warn"}}; }
const finding = category => ({category,severity:category==="credential-access"?"high":"medium",file:"index.js",line:1,snippet:"inert-labelled-evidence"});
function fixtures(now=Date.now()) {
  return contract.cases.map(([id,group,verdict,exitCode])=>{
    let before=snapshot(undefined,undefined,undefined,now),after=clone(before),rules=policy();
    const old=before.evidence['node_modules/alpha'],current=after.evidence['node_modules/alpha'];
    const replace=(nodes,deps,dev)=>{after=snapshot(nodes,deps,dev,now);};
    switch(id) {
      case 'add-direct':replace({'node_modules/alpha':entry('alpha'),'node_modules/beta':entry('beta')},{alpha:'^1.0.0',beta:'1.0.0'});break;
      case 'remove-direct':replace({},{});break;
      case 'upgrade-direct':replace({'node_modules/alpha':entry('alpha','1.1.0')},{alpha:'^1.0.0'});break;
      case 'downgrade-direct':before=snapshot({'node_modules/alpha':entry('alpha','1.1.0')},{alpha:'^1.0.0'},undefined,now);break;
      case 'add-transitive':replace({'node_modules/alpha':entry('alpha','1.0.0',{beta:'^1.0.0'}),'node_modules/beta':entry('beta')},{alpha:'^1.0.0'});break;
      case 'remove-transitive':before=snapshot({'node_modules/alpha':entry('alpha','1.0.0',{beta:'^1.0.0'}),'node_modules/beta':entry('beta')},{alpha:'^1.0.0'},undefined,now);break;
      case 'upgrade-transitive':before=snapshot({'node_modules/alpha':entry('alpha','1.0.0',{beta:'^1.0.0'}),'node_modules/beta':entry('beta')},{alpha:'^1.0.0'},undefined,now);replace({'node_modules/alpha':entry('alpha','1.0.0',{beta:'^1.0.0'}),'node_modules/beta':entry('beta','1.1.0')},{alpha:'^1.0.0'});break;
      case 'nearest-nested-resolution':before=snapshot({'node_modules/alpha':entry('alpha','1.0.0',{beta:'^1.0.0'}),'node_modules/beta':entry('beta')},{alpha:'^1.0.0'},undefined,now);replace({'node_modules/alpha':entry('alpha','1.0.0',{beta:'^1.0.0'}),'node_modules/beta':entry('beta'),'node_modules/alpha/node_modules/beta':entry('beta','1.1.0')},{alpha:'^1.0.0',beta:'^1.0.0'});break;
      case 'scoped-direct':replace({'node_modules/@scope/alpha':entry('@scope/alpha')},{'@scope/alpha':'^1.0.0'});break;
      case 'dev-dependency':replace({'node_modules/alpha':entry('alpha'),'node_modules/dev-tool':entry('dev-tool')},{alpha:'^1.0.0'},{'dev-tool':'1.0.0'});break;
      case 'edge-range-change':after.manifest.dependencies.alpha='~1.0.0';after.lock.packages[''].dependencies.alpha='~1.0.0';break;
      case 'dependency-source-changed':after.lock.packages['node_modules/alpha'].resolved='https://mirror.example.invalid/alpha.tgz';break;
      case 'same-version-integrity-changed':after.lock.packages['node_modules/alpha'].integrity=integrity('different-bytes');current.binding.integrity=after.lock.packages['node_modules/alpha'].integrity;break;
      case 'lifecycle-script-added':current.manifest.scripts.postinstall='node harmless-marker.js';break;
      case 'lifecycle-script-removed':old.manifest.scripts.postinstall='node harmless-marker.js';break;
      case 'license-changed':current.manifest.license='GPL-3.0-only';break;
      case 'maintainer-snapshot-changed':current.manifest.maintainers=['different-fixture-maintainer'];break;
      case 'provenance-snapshot-changed':current.manifest.provenance.status='absent';break;
      case 'network-finding-added':current.outcome.report.findings=[finding('network-access')];break;
      case 'credential-finding-added':current.outcome.report.findings=[finding('credential-access')];break;
      case 'finding-not-observed':old.outcome.report.findings=[finding('network-access')];break;
      case 'missing-candidate-evidence':after.evidence={};break;
      case 'missing-baseline-evidence':before.evidence={};break;
      case 'binding-name-mismatch':current.binding.name='other';break;
      case 'binding-version-mismatch':current.binding.version='9.0.0';break;
      case 'binding-integrity-mismatch':current.binding.integrity=integrity('unrelated');break;
      case 'expired-evidence':current.validUntil=new Date(now-1000).toISOString();break;
      case 'missing-source-check':current.outcome.assessment.checks.source='unavailable';break;
      case 'scanner-build-differs':current.outcome.assessment.engine.buildId='other-engine';break;
      case 'scan-policy-differs':current.outcome.assessment.policySha256='other-policy';break;
      case 'malformed-findings':current.outcome.report.findings=null;break;
      case 'missing-policy':rules=null;break;
      case 'unknown-policy-action':rules.rules['network-access']='allow';break;
      case 'lock-v2-unsupported':after.lock.lockfileVersion=2;break;
      case 'unsupported-source':after.lock.packages['node_modules/alpha'].resolved='http://registry.example.invalid/alpha.tgz';break;
      case 'workspace-unsupported':after.manifest.workspaces=['packages/*'];break;
      case 'peer-unsupported':after.lock.packages['node_modules/alpha'].peerDependencies={beta:'^1.0.0'};break;
      case 'optional-unsupported':after.manifest.optionalDependencies={beta:'^1.0.0'};break;
      case 'missing-edge-target':after.lock.packages['node_modules/alpha'].dependencies={missing:'^1.0.0'};break;
      case 'range-target-mismatch':after.manifest.dependencies.alpha='^2.0.0';after.lock.packages[''].dependencies.alpha='^2.0.0';break;
      case 'root-manifest-lock-mismatch':after.manifest.dependencies.alpha='~1.0.0';break;
      case 'unreachable-lock-entry':replace({'node_modules/alpha':entry('alpha'),'node_modules/orphan':entry('orphan')},{alpha:'^1.0.0'});break;
      case 'warn-policy':current.outcome.report.findings=[finding('network-access')];break;
      case 'block-policy':current.outcome.report.findings=[finding('network-access')];rules.rules['network-access']='block';break;
      case 'ignore-policy':current.outcome.report.findings=[finding('network-access')];rules.rules['network-access']='ignore';break;
      case 'ignore-cannot-clear-missing-evidence':after.evidence={};for(const key of Object.keys(rules.rules))rules.rules[key]='ignore';break;
      case 'unmapped-category':current.outcome.report.findings=[finding('unmapped-fixture-category')];break;
    }
    let reason=verdict==='safe'?'UPDATE_REVIEW_COMPLETE':verdict==='block'?'UPDATE_POLICY_BLOCK':group==='facts'||['warn-policy'].includes(id)?'UPDATE_POLICY_WARN':group==='evidence'||id==='ignore-cannot-clear-missing-evidence'?'UPDATE_EVIDENCE_INCOMPLETE':'UPDATE_INPUT_UNSUPPORTED';
    if(['missing-policy','unknown-policy-action','unmapped-category'].includes(id))reason='UPDATE_POLICY_UNAVAILABLE';
    return {id,group,before,after,policy:rules,expected:{verdict,exitCode,reason}};
  });
}
module.exports={fixtures,snapshot,entry,policy,outcome,finding};
