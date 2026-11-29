"use strict";
const {fixtures}=require('./fixtures');const contract=require('./contract-v1.2.json');
function cases(now=Date.now()){return contract.cases.map(([id,verdict,exitCode,reason])=>{const item=fixtures(now).find(c=>c.id==='unmapped-category');item.id=id;item.after.evidence['node_modules/alpha'].outcome.report.findings[0].category='constructor';item.expected={verdict,exitCode,reason};if(id==='explicit-constructor-category-block')item.policy.rules.constructor='block';return item;});}
module.exports={cases};
