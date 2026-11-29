"use strict";
// Structural expectations implied by the frozen named cases. These strengthen
// verdict checks; they never relax a frozen verdict/exit/reason expectation.
function structural(item,result) {
  if(result.installationApproved!==false||result.advisoryOnly!==true)return false;
  const has=(type,location)=>result.changes.some(c=>c.type===type&&c.location===location);
  const fact=category=>result.facts.some(f=>f.category===category&&/^(?:before|after)\./.test(f.reference)&&f.count>=1);
  switch(item.id){
    case 'no-change':return result.changes.length===0&&result.edgeChanges.length===0&&result.facts.length===0;
    case 'add-direct':return has('added','node_modules/beta')&&result.edgeChanges.some(e=>e.after?.target==='node_modules/beta'&&e.after.direct);
    case 'remove-direct':return has('removed','node_modules/alpha')&&result.edgeChanges.some(e=>e.before?.target==='node_modules/alpha'&&!e.after);
    case 'upgrade-direct':return has('updated','node_modules/alpha')&&result.changes[0].after.version==='1.1.0';
    case 'downgrade-direct':return has('updated','node_modules/alpha')&&result.changes[0].after.version==='1.0.0';
    case 'add-transitive':return has('added','node_modules/beta')&&result.edgeChanges.some(e=>e.after?.name==='beta'&&!e.after.direct);
    case 'remove-transitive':return has('removed','node_modules/beta')&&result.edgeChanges.some(e=>e.before?.name==='beta'&&!e.before.direct);
    case 'upgrade-transitive':return has('updated','node_modules/beta')&&result.edgeChanges.some(e=>e.after?.name==='beta'&&e.after.version==='1.1.0'&&!e.after.direct);
    case 'nearest-nested-resolution':return result.edgeChanges.some(e=>e.after?.from==='node_modules/alpha'&&e.after.target==='node_modules/alpha/node_modules/beta');
    case 'scoped-direct':return has('added','node_modules/@scope/alpha');
    case 'dev-dependency':return result.edgeChanges.some(e=>e.after?.name==='dev-tool'&&e.after.field==='devDependencies'&&e.after.direct);
    case 'edge-range-change':return result.changes.length===0&&result.edgeChanges.some(e=>e.after?.spec==='~1.0.0'&&e.before.spec==='^1.0.0');
    case 'dependency-source-changed':return fact('dependency-source-change');
    case 'same-version-integrity-changed':return fact('dependency-integrity-change');
    case 'lifecycle-script-added':case 'lifecycle-script-removed':return fact('lifecycle-script-change');
    case 'license-changed':return fact('license-change');
    case 'maintainer-snapshot-changed':return fact('ownership-change');
    case 'provenance-snapshot-changed':return fact('provenance-change');
    case 'network-finding-added':return fact('network-access')&&result.facts.some(f=>f.category==='network-access'&&f.change==='introduced');
    case 'credential-finding-added':return fact('credential-access');
    case 'finding-not-observed':return result.facts.some(f=>f.category==='network-access'&&f.change==='not-observed'&&f.action==='monitor');
    case 'ignore-policy':return result.facts.some(f=>f.category==='network-access'&&f.action==='ignore');
    default:return item.expected.verdict==='safe'||item.expected.verdict==='block'||result.limitations.length>0||result.facts.some(f=>f.action==='warn');
  }
}
module.exports={structural};
