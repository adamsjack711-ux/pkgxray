'use strict';
// Parse frozen fixture definitions; never import/evaluate or execute probe code.
const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto'),assert=require('node:assert/strict');
const acorn=require('../../src/vendor/acorn/acorn');
const sha=s=>crypto.createHash('sha256').update(s).digest('hex');
function derive(root,caseDef,fixtureRoot){
 const text=fs.readFileSync(path.join(root,caseDef.source),'utf8');
 const ast=acorn.parse(text,{ecmaVersion:'latest',sourceType:'module'}),objects=[];
 function walk(n){if(!n||typeof n!=='object')return;if(n.type==='ObjectExpression'&&n.properties.some(p=>p.key?.name==='name'&&p.value?.value===caseDef.name))objects.push(n);for(const v of Object.values(n))if(Array.isArray(v))v.forEach(walk);else if(v&&typeof v==='object')walk(v);}
 walk(ast);
 const prop=(o,key)=>o.properties.find(p=>(p.key.name||p.key.value)===key)?.value;
 function value(n){if(n.type==='Literal'&&typeof n.value==='string')return n.value;if(n.type==='TemplateLiteral'){let s='';for(let i=0;i<n.quasis.length;i++){assert.equal(typeof n.quasis[i].value.cooked,'string');s+=n.quasis[i].value.cooked;if(i<n.expressions.length){assert.equal(caseDef.name,'host-separation');assert.equal(text.slice(n.expressions[i].start,n.expressions[i].end),"JSON.stringify(path.join(root,'host-only-secret'))");s+=JSON.stringify(path.join(fixtureRoot,'host-only-secret'));}}return s;}throw Error('Unsupported frozen fixture expression');}
 const name=caseDef.name==='unsafe-archive'?'linked':caseDef.name;
 let files={'package/package.json':JSON.stringify({name:'resolver-'+name,version:'1.0.0',main:'index.js',scripts:caseDef.name==='unsafe-archive'?{}:{postinstall:'node probe.js'}}),'package/index.js':'module.exports = 42;\n'};
 if(caseDef.name==='unsafe-archive'){assert.equal(objects.length,0);return {files,symlink:{name:'package/escape',target:'/etc/passwd'}};}
 if(caseDef.name==='host-deadline'){assert.equal(objects.length,0);files['package/probe.js']='setInterval(()=>{},1000)';return {files};}
 assert.equal(objects.length,1);const obj=objects[0],code=prop(obj,'code');assert.equal(sha(text.slice(obj.start,obj.end)),caseDef.sourceObjectSha256);assert.equal(sha(text.slice(code.start,code.end)),caseDef.codeTemplateSha256);files['package/probe.js']=value(code);
 const extra=prop(obj,'files');if(extra){assert.equal(extra.type,'ObjectExpression');for(const p of extra.properties){assert.equal(p.computed,false);files['package/'+(p.key.value||p.key.name)]=value(p.value);}}
 return {files};
}
module.exports={derive};
if(require.main===module){const m=JSON.parse(fs.readFileSync(process.argv[2])),reports=JSON.parse(fs.readFileSync(process.argv[3]));console.log(JSON.stringify(reports.map(r=>({label:r.label,cases:m.cases.map(c=>({id:c.id,...derive(r.sourceRoot,c,r.fixtureRoot)}))}))));}
