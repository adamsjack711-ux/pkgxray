'use strict';
// Inventory only: parses fixture data and test declarations, never imports or
// runs the scanner, test callbacks, submitted code, package scripts or a model.
const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto');
const acorn=require('../../src/vendor/acorn/acorn');
const ROOT=path.resolve(__dirname,'../..'),sha=x=>crypto.createHash('sha256').update(x).digest('hex');
const escape=x=>String(x).replace(/~/g,'~0').replace(/\//g,'~1');
const sources=[],cases=[],inputs=new Map();
function read(file){const bytes=fs.readFileSync(path.join(ROOT,file));inputs.set(file,sha(bytes));return JSON.parse(bytes);}
function lines(text){const out=[0];for(let i=0;i<text.length;i++)if(text[i]==='\n')out.push(i+1);return out;}
function normalizedFiles(value,pointer){
 if(Array.isArray(value))return value.map((f,i)=>({path:String(f.path||f.name||`source-${i}`),text:String(f.content||f.text||f.source||''),pointer:pointer+'/'+i+'/'+('content'in f?'content':'text'in f?'text':'source')}));
 if(typeof value==='string')return[{path:'SOURCE_FILES',text:value,pointer}];
 return value&&typeof value==='object'?Object.entries(value).map(([name,value])=>({path:name,text:typeof value==='string'?value:JSON.stringify(value,null,2),pointer:pointer+'/'+escape(name)})):[];
}
function scalars(value,pointer,output=[]){
 if(value&&typeof value==='object'){for(const[k,v]of Object.entries(value))scalars(v,pointer+'/'+escape(k),output);}
 else output.push({jsonPointer:pointer,type:value===null?'null':typeof value,valueSha256:sha(JSON.stringify(value)),kind:'original-fixture-metadata-value'});
 return output;
}
function add(id,cohort,file,pointer,evidence,notes,adapter){
 const sourceKey='sourceFiles'in evidence?'sourceFiles':'SOURCE_FILES'in evidence?'SOURCE_FILES':'files';
 const extracted=normalizedFiles(evidence[sourceKey],pointer+'/'+sourceKey);
 cases.push({id,cohort,input:{file,sha256:inputs.get(file),jsonPointer:pointer,...(adapter?{adapter}: {})},declaredLabel:notes||null,sourceFiles:extracted.map(f=>({file:f.path,originalTextSha256:sha(f.text),utf16Length:f.text.length,utf8Bytes:Buffer.byteLength(f.text),lineStartsUtf16:lines(f.text),fixtureJsonPointer:adapter?(f.path===adapter.codeFile?adapter.codeJsonPointer:null):f.pointer,origin:adapter?'existing-unit-envelope-adapter':'original-fixture-text'})),metadataValues:scalars(Object.fromEntries(Object.entries(evidence).filter(([key])=>key!==sourceKey)),adapter?'':pointer).map(v=>({...v,...(adapter?{kind:'exact-unit-envelope-metadata-value',fixtureJsonPointer:null,unitFile:adapter.unitFile,unitFileSha256:adapter.unitFileSha256}:{})})),expected:{allHighFindingsMustResolve:true,zeroHighFindings:'retained-zero-denominator-control; never count as a resolved finding',noInventedLineNumbers:true,unresolvableOrUnsupportedHigh:'record failure with reason; never drop from denominator'}});
}
for(const kind of['benign','malicious'])for(const name of fs.readdirSync(path.join(ROOT,'benchmark/corpus',kind)).filter(n=>n.endsWith('.json')).sort()){
 const file=`benchmark/corpus/${kind}/${name}`,data=read(file);add(`calibration/${kind}/${name.slice(0,-5)}`,'calibration',file,'/evidence',data.evidence,{expect:data.expect,expectFinding:data.expectFinding||null});
}
for(const [cohort,file]of[['adversarial','benchmark/adversarial/cases.json'],['former-internal-holdout','benchmark/adversarial/holdout.json'],['credential-unit-contract','benchmark/v2-detection/cases-v1.json']]){
 const data=read(file);data.cases.forEach((c,i)=>add(cohort+'/'+c.id,cohort,file,`/cases/${i}/evidence`,c.evidence,{label:c.label||null,expect:c.expectedVerdict||null,family:c.family||c.group||null}));
}
for(const folder of['hardening','evasion'])for(const name of fs.readdirSync(path.join(ROOT,'test/fixtures',folder)).filter(n=>n.endsWith('.json')).sort()){
 const file=`test/fixtures/${folder}/${name}`,data=read(file);add(`source-unit/${folder}/${name.slice(0,-5)}`,'source-unit-json',file,'',data,null);
}
const unitFile='test/http-call-facts.test.js';inputs.set(unitFile,sha(fs.readFileSync(path.join(ROOT,unitFile))));
for(const version of['v1','v1.1']){
 const file=`ci/v2-engineering-evidence-v1/network-capability-contract-${version}.json`,data=read(file);
 data.cases.forEach((c,i)=>{const manifest=version==='v1'?{name:'inert-http-fact',version:'1.0.0',license:'MIT',repository:'https://github.com/example/inert'}:{name:'inert-http-scope',version:'1.0.0',license:'MIT'};add('http-unit/'+c.id,'http-unit-contract',file,`/cases/${i}`,{packageName:manifest.name,sourceFiles:{'package.json':JSON.stringify(manifest),[c.file||'index.js']:c.source}},c.expected,{kind:'exact-existing-http-unit-envelope',unitFile,unitFileSha256:inputs.get(unitFile),manifest,codeFile:c.file||'index.js',codeJsonPointer:`/cases/${i}/source`});});
}
if(cases.length!==343||new Set(cases.map(c=>c.id)).size!==343)throw Error('Declared structured population changed');
const modules=[],declarations=[];
function walk(node,callback){if(!node||typeof node!=='object')return;if(Array.isArray(node)){node.forEach(n=>walk(n,callback));return;}if(typeof node.type!=='string')return;callback(node);for(const[k,v]of Object.entries(node))if(!['loc','start','end'].includes(k))walk(v,callback);}
function visit(folder){for(const entry of fs.readdirSync(path.join(ROOT,folder),{withFileTypes:true})){const file=folder+'/'+entry.name;if(entry.isDirectory())visit(file);else if(/\.test\.(?:js|mjs)$/.test(file)){
 const bytes=fs.readFileSync(path.join(ROOT,file)),text=bytes.toString('utf8');let error=null,declared=0;inputs.set(file,sha(bytes));
 try{const tree=acorn.parse(text,{ecmaVersion:'latest',sourceType:file.endsWith('.mjs')?'module':'script',locations:true,allowAwaitOutsideFunction:true});walk(tree,node=>{if(node.type!=='CallExpression')return;const c=node.callee;const named=c.type==='Identifier'&&['test','it'].includes(c.name);const member=c.type==='MemberExpression'&&!c.computed&&((c.object.type==='Identifier'&&c.object.name==='test'&&['skip','todo','only'].includes(c.property.name))||c.property.name==='test');if(!named&&!member)return;const title=node.arguments[0];const literal=title?.type==='Literal'&&typeof title.value==='string';declared++;declarations.push({id:file+':'+node.loc.start.line+':'+node.start,module:file,moduleSha256:sha(bytes),line:node.loc.start.line,startUtf16:node.start,endUtf16:node.end,title:literal?title.value:'<dynamic test title>',status:'not-expanded/unsupported-for-citation-evaluation',reason:'Test declaration is not a complete independently frozen scanner-input fixture. Do not execute test callbacks to extract source; no pass or finding count inferred.',structuredLineage: file===unitFile?'HTTP27 already included above':file==='test/v2-credential-flow.test.js'?'credential25 already included above':null});});}catch(e){error='AST parse unsupported: '+e.name;}
 modules.push({file,sha256:sha(bytes),declaredTestCalls:error?null:declared,status:error?'unsupported-parse':'declarations-inventoried-not-executed',...(error?{reason:error}:{})});
}}}
visit('test');
const population={schemaVersion:1,contractId:'finding-citations-structured-population-v1',status:'proposed-frozen-before-citation-measurement',sourceRuntimeBaseline:'f256f5fc80714faee9da03bbd05b679ae76520bd',sourceRuntimeCandidate:'73241f89d1ad289234dac6042a7afd4802035036',scannerExecuted:false,total:cases.length,cohorts:Object.fromEntries([...new Set(cases.map(c=>c.cohort))].map(group=>[group,cases.filter(c=>c.cohort===group).length])),cases,inputs:[...inputs].filter(([file])=>!modules.some(m=>m.file===file)||file===unitFile).map(([file,sha256])=>({file,sha256})),limits:['Internal authored/correlated fixtures, including former internal holdout; no independent detection accuracy/prevalence claim.','All343 inputs remain, including zero-HIGH controls. Denominator is every actual HIGH finding, not only one finding or one verdict per fixture.','Inline/dynamic unit declarations are retained separately as unsupported/unexpanded; none counted as passed or silently treated as a scanner fixture.','No source or renderer changes authorized by this freeze. Existing JSON findings and existing Markdown explanations must both be retained for baseline/candidate comparison.']};
const unitLedger={schemaVersion:1,contractId:'finding-citations-unit-declarations-v1',status:'explicit-unexpanded-universe-not-citation-pass-evidence',scannerExecuted:false,scope:'ALL syntactic test/it/subtest declarations in test/**/*.test.js and test/**/*.test.mjs; test callbacks never run. Not all declarations are scanner inputs.',modules:modules.sort((a,b)=>a.file.localeCompare(b.file)),totalDeclarations:declarations.length,unsupportedOrUnexpandedDeclarations:declarations.length,declarations:declarations.sort((a,b)=>a.id.localeCompare(b.id)),limits:['Dynamic loops may generate more runtime inputs than declarations; expansion cardinality remains unknown, never asserted zero.','Some declarations test installation, metadata, CLI or helper behavior rather than source findings; ledger makes this explicit without inventing citation outcomes.','Malformed/unparseable modules remain unsupported in modules list, not dropped.']};
for(const[name,value]of[['population-v1.json',population],['unit-declarations-v1.json',unitLedger]]){const file=path.join(__dirname,name),raw=JSON.stringify(value,null,2)+'\n';if(fs.existsSync(file)&&fs.readFileSync(file,'utf8')!==raw)throw Error('Refuse changed frozen inventory');fs.writeFileSync(file,raw);fs.writeFileSync(file+'.sha256',sha(raw)+'  '+name+'\n');}
console.log(JSON.stringify({structured:cases.length,sourceFiles:cases.reduce((n,c)=>n+c.sourceFiles.length,0),modules:modules.length,declarations:declarations.length,unsupportedModules:modules.filter(m=>m.status==='unsupported-parse').length,scannerExecuted:false}));
