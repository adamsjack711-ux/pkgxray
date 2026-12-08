"use strict";
const test=require("node:test"),assert=require("node:assert/strict"),crypto=require("node:crypto");
const {analyzeInputFlowRecord:analyze,LIMITS,GAP_KINDS}=require("../src/actions-input-flows-core");
const sha=s=>crypto.createHash("sha256").update(s).digest("hex");
const cp="const cp=require('node:child_process');",input="process.env.INPUT_COMMAND",secret="process.env.INPUT_TOKEN";
function snapshot(source,{origin="event-untrusted",literal="inert configured literal",sources={},references=[],formats={},format="cjs",roots=[{phase:"main",file:"main.js",line:7}],invocation=true,bindings={}}={}){
 const inputs=["command","token","flag"].map((id,i)=>({id,key:`INPUT_${id.toUpperCase()}`,inputHash:sha(id),line:i+2,defaultValue:"inert-metadata-default",required:true}));
 return{sources:{"main.js":source,...sources},sourceContext:invocation?"workspace":"action-repository",moduleFormats:Object.entries({"main.js":format,...formats}).map(([file,format])=>({file,format})),moduleReferences:references,
  profiles:[{metadataFile:"action.yml",metadataSHA256:sha("inert metadata"),inputs,roots}],invocations:invocation?[{metadataFile:"action.yml",callerFile:".github/workflows/inert.yml",callerLine:9,identityResolved:true,invocationHash:sha("inert invocation"),bindings:inputs.map(i=>({key:i.key,inputHash:i.inputHash,line:11,origin:bindings[i.id]||origin,...((bindings[i.id]||origin)==="literal"?{literal}:{})}))}]:[],gaps:[]};
}
const run=(source,options={},limits)=>analyze(snapshot(source,options),limits?{limits}:undefined);
const roles=r=>r.facts.map(f=>f.sinkRole);
const gap=(r,name)=>assert.ok(r.coverage.gapCounts[name]>0,`${name}: ${JSON.stringify(r.coverage.gapCounts)}`);
const noFacts=r=>assert.deepEqual(r.facts,[]);

test("declared input sources preserve exact origin distinctions without literal/default/identifier-name guesses",()=>{
 for(const origin of ["event-untrusted","secret-context","unknown"]){const r=run(cp+`cp.exec(${input});`,{origin});assert.deepEqual(roles(r),["shell-command"]);assert.equal(r.facts[0].originKind,origin);assert.equal(r.facts[0].flow,"may");assert.equal(r.facts[0].inputHash,sha("command"));}
 const caller=run(cp+`cp.exec(${input});`,{invocation:false});assert.equal(caller.facts[0].originKind,"caller-unknown");
 noFacts(run(cp+`cp.exec(${input});`,{origin:"literal"}));
 const missing=run(cp+"cp.exec(process.env.INPUT_UNDECLARED);");noFacts(missing);gap(missing,"unknown-input");
 noFacts(run(cp+"const token='public';cp.exec(token);",{origin:"secret-context"}));
 const hyphen=snapshot(cp+"cp.exec(process.env['INPUT_COMMAND-NAME']);");hyphen.profiles[0].inputs[0].key="INPUT_COMMAND-NAME";hyphen.invocations[0].bindings[0].key="INPUT_COMMAND-NAME";assert.equal(analyze(hyphen).facts.length,1);
});

test("aliases, destructuring, object fields and captured input helpers retain only actual source/API bindings",()=>{
 for(const source of [
  cp+`const a=${input};const b=a;cp.exec(b);`,
  `const {exec:launch}=require('child_process');const {env}=process;const {INPUT_COMMAND:cmd}=env;launch(cmd);`,
  cp+`const record={cmd:${input}};const alias=record;cp.exec(alias.cmd);`,
  cp+`function identity(x){const y=x;return y;}cp.exec(identity(${input}));`,
  cp+`function getInput(name){return process.env['INPUT_'+name.toUpperCase()].trim();}cp.exec(getInput('command'));`,
  cp+`const helpers={read(x){return x;}};cp.exec(helpers.read(${input}));`,
  cp+`const a=[${input}];const [cmd]=a;cp.exec(cmd);`
 ])assert.deepEqual(roles(run(source)),["shell-command"],source);
 for(const source of [
  cp+`let cmd=${input};cmd='public';cp.exec(cmd);`,
  cp+`const a={cmd:${input}};const b=a;b.cmd='public';cp.exec(a.cmd);`,
  cp+`const a=[${input}];const alias=a;alias.length=0;cp.exec(a[0]);`,
  cp+`function choose(x){return 'public';}cp.exec(choose(${input}));`,
  cp+`function inspect(process){cp.exec(process.env.INPUT_COMMAND);}inspect({env:{INPUT_COMMAND:'public'}});`,
  `const cp={exec(value){return value;}};cp.exec(${input});`,
  cp+`const getInput=()=> 'public';cp.exec(getInput('token'));`
 ])noFacts(run(source));
});

test("native method receivers, arrow lexical this and parameter default TDZ cannot invent dataflow",()=>{
 for(const source of [
  cp+`const str=${input};const trim=str.trim;cp.exec(trim());`,
  cp+`const str=${input};const holder={trim:str.trim};cp.exec(holder.trim());`,
  cp+`const holder={cmd:${input},read:()=>this.cmd};cp.exec(holder.read());`,
  cp+`function read(first=process.env.INPUT_COMMAND,process={}){return first;}cp.exec(read());`,
  `const net=require('https');const req=net.request('https://example.invalid/inert',{method:'POST'});const write=req.write;write(${secret});`
 ]){const r=run(source,{origin:"secret-context"});noFacts(r);assert.ok(Object.values(r.coverage.gapCounts).some(Boolean));}
 noFacts(run(cp+`if(typeof cp.exec==='string')cp.exec(${input});`));
 noFacts(run(cp+`const object={};if(object!==object)cp.exec(${input});`));
 assert.deepEqual(roles(run(cp+`const holder={cmd:${input},read(){const inner=()=>this.cmd;return inner();}};cp.exec(holder.read());`)),["shell-command"]);
});

test("named function expressions keep private self-name scope distinct from globals and parameters",()=>{
 const shadowed=run(cp+`const f=function process(){cp.exec(process.env.INPUT_COMMAND);};f();`);noFacts(shadowed);gap(shadowed,"unknown-property");
 const loader=run(cp+`const f=function require(){return require('./helper.cjs');};cp.exec(f());`,{sources:{"helper.cjs":`module.exports=${input};`},formats:{"helper.cjs":"cjs"},references:[{from:"main.js",request:"./helper.cjs",target:"helper.cjs",kind:"cjs",status:"collected"}]});noFacts(loader);gap(loader,"recursive-call");assert.equal(loader.coverage.filesParsed,1);
 const defaultSelf=run(cp+`const f=function process(value=process){cp.exec(value.env.INPUT_COMMAND);};f();`);noFacts(defaultSelf);gap(defaultSelf,"unknown-property");
 assert.deepEqual(roles(run(cp+`const f=function ordinary(value){return value;};cp.exec(f(${input}));`)),["shell-command"]);
 assert.deepEqual(roles(run(cp+`const f=function process(process){return process.env.INPUT_COMMAND;};cp.exec(f(globalThis.process));`)),["shell-command"]);
 assert.deepEqual(roles(run(cp+`const f=function self(value){if(self===f)return value;return 'public';};cp.exec(f(${input}));`)),["shell-command"]);
 const implicit=run(cp+`const f=function arguments(){if(typeof arguments==='undefined')cp.exec(${input});};f();`);noFacts(implicit);gap(implicit,"unsupported-syntax");
 const implicitFunction=run(cp+`const f=function arguments(){if(typeof arguments==='function')cp.exec(${input});};f();`);noFacts(implicitFunction);gap(implicitFunction,"unsupported-syntax");
 assert.deepEqual(roles(run(cp+`const f=function ordinary(arguments){return arguments;};cp.exec(f(${input}));`)),["shell-command"]);
 const lexical=run(cp+`function outer(){const read=()=>arguments;if(typeof read()==='undefined')cp.exec(${input});}outer();`);noFacts(lexical);gap(lexical,"unknown-binding");
 const hidden=run(cp+`const f=function hidden(){};hidden();cp.exec(${input});`);noFacts(hidden);gap(hidden,"unknown-binding");
});

test("ordinary-function arguments barriers prevent outer-binding authority without modeling argument objects",()=>{
 for(const source of [
  cp+`const arguments=process;function run(){cp.exec(arguments.env.INPUT_COMMAND);}run();`,
  cp+`function arguments(){if(typeof arguments==='function')cp.exec(${input});}arguments();`,
  cp+`const arguments=process;function run(){const arrow=()=>arguments;cp.exec(arrow().env.INPUT_COMMAND);}run();`,
  cp+`function run(){var arguments;if(typeof arguments==='undefined')cp.exec(${input});}run();`,
  cp+`if(typeof arguments==='undefined')cp.exec(${input});`,
  cp+`function outer(arguments){function set(){arguments=cp.exec;}set();arguments(${input});}outer(function(){});`
 ]){const r=run(source);noFacts(r);gap(r,"unknown-binding");}
 assert.deepEqual(roles(run(cp+`function run(arguments){cp.exec(arguments);}run(${input});`)),["shell-command"]);
 assert.deepEqual(roles(run(cp+`function run(){const arrow=(arguments)=>cp.exec(arguments);arrow(${input});}run();`)),["shell-command"]);
 assert.deepEqual(roles(run(cp+`function run(){{const arguments=${input};cp.exec(arguments);}}run();`)),["shell-command"]);
});

test("strictness, Annex B block functions, wrapper parameters and native identities preserve binding semantics",()=>{
 const annex=cp+`if(false){function process(){}}cp.exec(${input});`;const held=run(annex);noFacts(held);gap(held,"unsupported-syntax");
 assert.deepEqual(roles(run("'use strict';"+annex)),["shell-command"]);
 assert.deepEqual(roles(run(cp+`function run(){'use strict';if(false){function process(){}}cp.exec(${input});}run();`)),["shell-command"]);
 noFacts(run(cp+`function run(){if(this===undefined)cp.exec(${input});}run();`));
 assert.deepEqual(roles(run(cp+`function run(){'use strict';if(this===undefined)cp.exec(${input});}run();`)),["shell-command"]);
 assert.deepEqual(roles(run(cp+`function run(){cp.exec(this.process.env.INPUT_COMMAND);}run();`)),["shell-command"]);
 const identities=run(cp+`if(console.log===console.error)cp.exec(${input});`);noFacts(identities);gap(identities,"unknown-transform");
 assert.deepEqual(roles(run(cp+`const log=console.log;if(log===log)cp.exec(${input});`)),["shell-command"]);
 for(const declaration of ["const __dirname='invalid';","let __filename='invalid';","const {value:__filename}={value:'invalid'};"]){const r=run(cp+declaration+`cp.exec(${input});`);noFacts(r);gap(r,"unsupported-pattern");}
 assert.deepEqual(roles(run(cp+`var __dirname;cp.exec(${input});`)),["shell-command"]);
});

test("inherited object/array and opaque request properties are gaps, while real own/missing fields stay distinct",()=>{
 for(const expression of ["({}).toString","({}).hasOwnProperty","[].valueOf","[].map","[].hasOwnProperty"]){const r=run(cp+`if(${expression}===undefined)cp.exec(${input});`);noFacts(r);gap(r,"prototype-operation");}
 const request=run(cp+`const net=require('https');const req=net.request('https://example.invalid/inert',{method:'POST'});if(req.method===undefined)cp.exec(${input});`);noFacts(request);gap(request,"unknown-property");
 for(const before of ["const o={toString:undefined};","const o={};o.toString=undefined;","const o={};"]){const key=before==="const o={};"?"inertMissing":"toString";assert.deepEqual(roles(run(cp+before+`if(o.${key}===undefined)cp.exec(${input});`)),["shell-command"]);}
 assert.deepEqual(roles(run(cp+`const o={};o.toString=${input};cp.exec(o.toString);`)),["shell-command"]);
});

test("known CJS/runtime and standard API result shapes are not guessed undefined",()=>{
 const moduleShape=run(cp+`if(module.filename===undefined)cp.exec(${input});`);noFacts(moduleShape);gap(moduleShape,"unknown-property");
 for(const condition of ["__dirname===undefined","__filename===undefined","!__dirname","typeof process.env.INPUT_COMMAND===undefined",`String(${input})===undefined`,`('prefix'+${input})===undefined`,`JSON.stringify({value:${input}})===undefined`,`cp.spawn('inert-tool',[])===undefined`,`fetch('https://example.invalid/inert',{method:'POST',body:'public'})===undefined`])noFacts(run(cp+`if(${condition})cp.exec(${input});`));
 const backpressure=run(cp+`const net=require('https');const req=net.request('https://example.invalid/inert',{method:'POST'});if(!req.write('public'))cp.exec(${input});`);assert.deepEqual(roles(backpressure),["shell-command"]);
});

test("input string-or-undefined type guards and non-NaN alias identity preserve feasible sink types",()=>{
 for(const guard of ["x===undefined","undefined===x","typeof x==='undefined'","'undefined'===typeof x","typeof x==='number'","x!==x","x!=x"]){const r=run(cp+`const x=${input};if(${guard})cp.exec(x);`);noFacts(r);}
 for(const guard of ["x!==undefined","undefined!==x","typeof x==='string'","x===x","x==x"]){assert.deepEqual(roles(run(cp+`const x=${input};if(${guard})cp.exec(x);`)),["shell-command"],guard);}
 for(const derive of [`String(${input})`,`'prefix'+${input}`,`JSON.stringify({value:${input}})`,`JSON.stringify(${input})`])noFacts(run(cp+`const x=${derive};const y=x;if(x!==y)cp.exec(x);`));
 for(const derive of [`${input}+undefined`,`${input}+process.env.INPUT_FLAG`]){const r=run(cp+`const x=${derive};if(x!==x)cp.exec(x);`);noFacts(r);gap(r,"unknown-transform");}
 noFacts(run(cp+`const x=${input};if(x===NaN)cp.exec(x);`));
 const absentJSON=run(`const token=${secret};if(typeof token==='undefined')fetch('https://example.invalid/inert',{method:'POST',body:JSON.stringify({token,other:${input}})});`,{bindings:{token:"secret-context",command:"event-untrusted"}});noFacts(absentJSON);
 const absentArray=run(`const token=${secret};if(token===undefined)fetch('https://example.invalid/inert',{method:'POST',body:JSON.stringify([token,${input}])});`,{bindings:{token:"secret-context",command:"event-untrusted"}});noFacts(absentArray);
 noFacts(run(cp+`const x=${input};if(x!==undefined&&x===undefined)cp.exec(x);`));
 noFacts(run(cp+`const x=${input};if(x==='left'&&x==='right')cp.exec(x);`));
 noFacts(run(cp+`function guard(x){if(typeof x==='undefined')cp.exec(x);}guard(${input});`));
 assert.deepEqual(roles(run(cp+`function guard(x){if(typeof x==='string')cp.exec(x);}guard(${input});`)),["shell-command"]);
});

test("literal-dead code, early returns, branch-local aliases and overwritten values do not manufacture flow",()=>{
 noFacts(run(cp+`if(false)cp.exec(${input});function dormant(){cp.exec(${input});}`));
 noFacts(run(cp+`function choose(x){return 'public';cp.exec(x);}choose(${input});`));
 noFacts(run(cp+`let cmd=${input};if(process.env.INPUT_FLAG){cmd='left';}else{cmd='right';}cp.exec(cmd);`));
 assert.deepEqual(roles(run(cp+`let cmd='public';if(process.env.INPUT_FLAG){cmd=${input};}cp.exec(cmd);`)),["shell-command"]);
 const exclusive=run(cp+`const flag=process.env.INPUT_FLAG;let cmd='public';if(flag){cmd=${input};}if(!flag){cp.exec(cmd);}`);noFacts(exclusive);
 const alias=run(cp+`const a={cmd:'public'};const b=a;if(process.env.INPUT_FLAG){b.cmd=${input};}cp.exec(a.cmd);`);assert.equal(alias.facts.length,1);
 noFacts(run(cp+`const cmd=${input};{const cmd='public';cp.exec(cmd);}`));
});

test("throws in templates, arrays, object properties, arguments and defaults stop later sinks",()=>{
 const fail="function fail(){throw 'inert';}";
 for(const source of [
  cp+fail+`cp.exec(\`\${${input}}\${fail()}\`);`,
  cp+fail+`const argv=['-c',${input},fail()];cp.execFile('sh',argv);`,
  cp+fail+`const opts={cmd:${input},later:fail()};cp.exec(opts.cmd);`,
  cp+fail+`function consume(first,second){cp.exec(first);}consume(${input},fail());`,
  cp+fail+`function consume(cmd=fail()){cp.exec(${input});}consume();`
 ])noFacts(run(source));
});

test("all value-consumption paths resolve immutable refinements without rereading mutated bindings",()=>{
 noFacts(run(cp+`let value=${input};if(value===undefined){value+='fixed';cp.exec(value);}`));
 noFacts(run(cp+`let value=${input};if(value==='literal'){value+='fixed';cp.exec(value);}`));
 assert.deepEqual(roles(run(cp+`let value=${input};value+=(value='fixed');cp.exec(value);`)),["shell-command"]);
 noFacts(run(cp+`const value=${input};const args=['-c',value];if(value===undefined)cp.spawn('sh',args);`));
 assert.deepEqual(roles(run(cp+`const value=${input};const args=['-c',value];if(typeof value==='string')cp.spawn('sh',args);`)),["interpreter-code"]);
 noFacts(run(`const value=${secret};const opts={method:'POST',body:value};if(value===undefined)fetch('https://example.invalid/inert',opts);`,{origin:"secret-context"}));
 assert.deepEqual(roles(run(`const value=${secret};const opts={method:'POST',body:value};if(typeof value==='string')fetch('https://example.invalid/inert',opts);`,{origin:"secret-context"})),["request-body"]);
 noFacts(run(cp+`const value=${input};const array=[value];if(value===undefined){const [item='fixed']=array;cp.exec(item);}`));
 noFacts(run(cp+`const value=${input};const object={value};if(value===undefined){let alias=object.value;alias+='fixed';cp.exec(alias);}`));
 const sparse=run(cp+`const value=${input};const args=['-c',value];args.length=3;cp.spawn('sh',args);`);noFacts(sparse);gap(sparse,"invalid-options");
 const options={sources:{"helper.cjs":`module.exports=${input};`},formats:{"helper.cjs":"cjs"},references:[{from:"main.js",request:"./helper.cjs",target:"helper.cjs",kind:"cjs",status:"collected"}]};
 noFacts(run(cp+`const value=require('./helper.cjs');if(value===undefined)cp.exec(require('./helper.cjs'));`,options));
 assert.deepEqual(roles(run(cp+`const value=require('./helper.cjs');if(typeof value==='string')cp.exec(require('./helper.cjs'));`,options)),["shell-command"]);
 const local=run(cp+`module.exports=${input};if(module.exports===undefined){let value=module.exports;value+='fixed';cp.exec(value);}`);noFacts(local);
 noFacts(run(cp+`const value=${input};value.concat((function(){if(value===undefined)cp.exec(${secret});return 'fixed';})());`));
});

test("unsupported lexical classes and resource-declaration kinds cannot manufacture prefix authority",()=>{
 for(const source of [cp+`cp.exec(${input});class process{}`,cp+`function run(){cp.exec(${input});class process{}}run();`]){const r=run(source);noFacts(r);gap(r,"unsupported-syntax");}
 const exported=run(`import {exec} from 'node:child_process';exec(${input});export class process{}`,{format:"esm"});noFacts(exported);gap(exported,"unsupported-syntax");
 for(const source of [
  `import cp from 'node:child_process' with {type:'json'};cp.exec(${input});`,
  `import {exec} from 'node:child_process';exec(${input});export {default} from './helper.mjs' with {type:'json'};`
 ]){const r=run(source,{format:"esm",sources:{"helper.mjs":"export default 'inert';"},formats:{"helper.mjs":"esm"},references:[{from:"main.js",request:"./helper.mjs",target:"helper.mjs",kind:"esm",status:"collected"}]});noFacts(r);gap(r,"unsupported-syntax");}
 const expression=run(cp+`cp.exec(${input});const unrelated=class process{};`);assert.deepEqual(roles(expression),["shell-command"]);gap(expression,"unsupported-syntax");
 for(const source of [cp+`function run(){using value=1;cp.exec(${input});}run();`,cp+`cp.exec(${input});function dormant(){using value=1;}`]){const r=run(source);noFacts(r);gap(r,"unsupported-syntax");}
 for(const declaration of ["using value=1;","await using value=1;"]){const r=run(`import {exec} from 'node:child_process';exec(${input});${declaration}`,{format:"esm"});noFacts(r);gap(r,"unsupported-syntax");}
});

test("shell command, executable selection, ordinary argv and explicit interpreter-code roles stay separate",()=>{
 assert.deepEqual(roles(run(cp+`cp.execSync(${input});`)),["shell-command"]);
 assert.deepEqual(roles(run(cp+`cp.execFile(${input},[]);`)),["executable-path"]);
 assert.deepEqual(roles(run(cp+`cp.spawn(${input},[]);`)),["executable-path"]);
 for(const method of ["execFile","execFileSync","spawn","spawnSync"]){noFacts(run(cp+`cp.${method}('ordinary-tool',[${input}],{shell:false});`));assert.deepEqual(roles(run(cp+`cp.${method}('ordinary-tool',[${input}],{shell:true});`)),["shell-command"]);}
 for(const [program,flag]of [["sh","-c"],["bash","-c"],["/bin/sh","-c"],["node","-e"],["node","--eval"],["python3","-c"]])assert.deepEqual(roles(run(cp+`cp.execFile(${JSON.stringify(program)},[${JSON.stringify(flag)},${input}]);`)),["interpreter-code"]);
 for(const [program,flag]of [["tool","-c"],["node","--print"],["sh","script.sh"],["python3","file.py"]])noFacts(run(cp+`cp.execFile(${JSON.stringify(program)},[${JSON.stringify(flag)},${input}]);`));
});

test("invalid process overloads, callback forms, flags/options and deterministic NUL failures never earn facts",()=>{
 for(const source of [
  `cp.exec(${input},{shell:false});`, `cp.execSync(${input},()=>{});`,
  `cp.spawn('sh',['-c',${input}],()=>{});`,`cp.execFile('sh',['-c',${input}],{shell:'custom'});`,
  `cp.execFile('tool',${input});`,`cp.execFile('sh',['-c',${input}],{signal:false});`,
  `cp.exec(${input}+'\u0000');`,`cp.execFile('sh',['-c',${input}+'\u0000']);`,
  `cp.exec(${input},{shell:'\u0000'});`,`cp.spawn(42,[${input}]);`
 ]){const r=run(cp+source);noFacts(r);assert.ok(Object.values(r.coverage.gapCounts).some(Boolean),source);}
 const callback=run(cp+`cp.exec(${input},()=>{cp.exec(${secret});});cp.exec(${input});`);assert.equal(callback.facts.length,1);gap(callback,"callback-contract");
});

test("only sensitive configured input body data reaches outbound body facts, never headers/URL/public co-location",()=>{
 const body=`fetch('https://example.invalid/inert',{method:'POST',body:${secret}});`;
 assert.deepEqual(roles(run(body,{origin:"secret-context"})),["request-body"]);
 for(const origin of ["literal","event-untrusted","unknown"]){noFacts(run(body,{origin}));}
 noFacts(run(body,{invocation:false}));
 noFacts(run(`fetch('https://example.invalid/inert',{method:'POST',body:'public',headers:{Authorization:${secret}}});`,{origin:"secret-context"}));
 const destination=run(`fetch(${secret},{method:'POST',body:'public'});`,{origin:"secret-context"});noFacts(destination);gap(destination,"invalid-destination");
 const json=run(`const record={value:${secret}};const opts={method:'POST',body:JSON.stringify(record)};fetch('https://example.invalid/inert',opts);`,{origin:"secret-context"});assert.deepEqual(roles(json),["request-body"]);
 noFacts(run(`const opts={method:'POST',body:${secret}};const alias=opts;alias.body='public';fetch('https://example.invalid/inert',opts);`,{origin:"secret-context"}));
 for(const method of ["GET","HEAD","TRACE","CONNECT","PΟST"]){const r=run(body.replace("'POST'",JSON.stringify(method)),{origin:"secret-context"});noFacts(r);gap(r,"invalid-options");}
 for(const option of ["signal:false","credentials:'invented'","headers:{'Bad Header':'x'}","headers:{X:'bad\\nvalue'}"]){const r=run(body.replace('body:',option+',body:'),{origin:"secret-context"});noFacts(r);gap(r,"invalid-options");}
 noFacts(run(`fetch('https://example.invalid/inert',{method:'POST',headers:{X:${secret}+'\\n'},body:${secret}});`,{origin:"secret-context"}));
 for(const expression of [`JSON.stringify({value:${secret}},[])`,`JSON.stringify({get value(){return ${secret};}})`,`JSON.stringify({toJSON(){return ${secret};}})`]){const r=run(body.replace(secret,expression),{origin:"secret-context"});noFacts(r);assert.ok(Object.values(r.coverage.gapCounts).some(Boolean));}
});

test("BigInt nested in modeled JSON cannot bypass stringify failure through an unknown input field",()=>{
 for(const object of [`{token:${secret},n:1n}`,`{token:${secret},nested:{n:1n}}`,`{token:${secret},nested:[1n]}`,`[${secret},{nested:[1n]}]`]){const r=run(`fetch('https://example.invalid/inert',{method:'POST',body:JSON.stringify(${object})});`,{origin:"secret-context"});noFacts(r);gap(r,"unknown-transform");}
 for(const object of [`{token:${secret},n:1}`,`{token:${secret},nested:{n:'1'}}`,`[${secret},{nested:[1]}]`])assert.deepEqual(roles(run(`fetch('https://example.invalid/inert',{method:'POST',body:JSON.stringify(${object})});`,{origin:"secret-context"})),["request-body"]);
});

test("symbolic transformed predicates retain an explicit relation gap while known truth invariants stay exact",()=>{
 for(const source of [
  cp+`const value=${input};let launch=function(){};if(value.trim())launch=cp.exec;if(!value.trim())launch(value);`,
  cp+`const text=${input}.trim();if(text)cp.exec(text);`,
  `const value=${secret};const text=JSON.stringify(value);if(text===undefined)fetch('https://example.invalid/inert',{method:'POST',body:value});`,
  `const value=${secret};const text=JSON.stringify(value);if(typeof text==='undefined')fetch('https://example.invalid/inert',{method:'POST',body:value});`
 ]){const r=run(source,{origin:"secret-context"});noFacts(r);gap(r,"unknown-transform");}
 for(const expression of [`'fixed'+${input}`,`JSON.stringify({value:${input}})`,`JSON.stringify([${input}])`]){const dead=run(cp+`if(!(${expression}))cp.exec(${input});`);noFacts(dead);assert.equal(dead.coverage.gapCounts['unknown-transform'],0);assert.deepEqual(roles(run(cp+`if(${expression})cp.exec(${input});`)),["shell-command"]);}
 assert.deepEqual(roles(run(cp+`cp.exec(${input}.trim());`)),["shell-command"]);
 assert.deepEqual(roles(run(cp+`cp.exec(String(${input}));`)),["shell-command"]);
 assert.deepEqual(roles(run(cp+`if(!'   '.trim())cp.exec(${input});`)),["shell-command"]);
});

test("String and trim preserve command/header constraints, ByteString bounds and BigInt throws stay explicit",()=>{
 const value=input,post=header=>`fetch('https://example.invalid/inert',{method:'POST',body:${secret},headers:{X:${header}}});`;
 for(const expression of ["'\\u0100'","'\\ud800'",`('a\\nb'+${value}).trim()`,`String('a\\nb'+${value})`,`String('\\u0100'+${value})`,`('\\u00ff'+${value}).toUpperCase()`]){const r=run(post(expression),{origin:"secret-context"});noFacts(r);gap(r,"invalid-options");}
 for(const expression of [`String('a\\0b'+${value})`,`('a\\0b'+${value}).trim()`,`String(('a\\0b'+${value}).trim())`]){const r=run(cp+`cp.exec(${expression});`);noFacts(r);gap(r,"invalid-overload");}
 for(const source of [cp+`+1n;cp.exec(${input});`,cp+`-1n;cp.exec(${input});`,`fetch('https://example.invalid/inert',{method:'POST',body:JSON.stringify({n:-1n,token:${secret}})});`]){const r=run(source,{origin:"secret-context"});noFacts(r);gap(r,"unknown-transform");}
 for(const header of ["'ascii'","'\\u00e9'","' ASCII '.trim()","'ABC'.toLowerCase()","JSON.stringify({value:'\\n'})"]){assert.deepEqual(roles(run(post(header),{origin:"secret-context"})),["request-body"],header);}
 const jsonBody=run(`fetch('https://example.invalid/inert',{method:'POST',body:JSON.stringify({n:-1,token:'a\\0b'+${secret}})});`,{origin:"secret-context"});assert.deepEqual(roles(jsonBody),["request-body"]);
 const heldJSONHeader=run(post(`JSON.stringify({value:${value}})`),{origin:"secret-context"});noFacts(heldJSONHeader);gap(heldJSONHeader,"invalid-options");
});

test("symbolic nullish/default splits hold and mixed truth/type guards cannot invent incompatible paths",()=>{
 const value=`const value=${input};let launch=function(){};`;
 for(const source of [cp+value+`value??(launch=cp.exec);if(value!==undefined)launch(value);`,cp+value+`function choose(x=(launch=cp.exec)){return x;}choose(value);if(value!==undefined)launch(value);`]){const r=run(source);noFacts(r);gap(r,"unknown-transform");}
 for(const condition of ["undefined","null"]){assert.deepEqual(roles(run(cp+`let launch=function(){};${condition}??(launch=cp.exec);launch(${input});`)),["shell-command"]);}
 noFacts(run(cp+`let launch=function(){};'present'??(launch=cp.exec);launch(${input});`));
 assert.deepEqual(roles(run(cp+`let launch=function(){};function choose(x=(launch=cp.exec)){return x;}choose(undefined);launch(${input});`)),["shell-command"]);
 noFacts(run(cp+`let launch=function(){};function choose(x=(launch=cp.exec)){return x;}choose('present');launch(${input});`));
 for(const inner of ["value===undefined","typeof value==='undefined'","value===''"]){noFacts(run(cp+`const value=${input};if(value){if(${inner})cp.exec(${secret});}`));}
 for(const inner of ["value!==undefined","typeof value==='string'"]){assert.deepEqual(roles(run(cp+`const value=${input};if(value){if(${inner})cp.exec(${secret});}`)),["shell-command"]);}
 for(const source of [
  cp+`const value=${input};if(typeof value==='string'&&value!==''){if(!value)cp.exec(${secret});}`,
  cp+`const value=${input};if(!value){if(typeof value==='string'&&value!=='')cp.exec(${secret});}`,
  cp+`const value=${input};const absent=value===undefined;if(value==='present'){if(absent)cp.exec(${secret});}`,
  cp+`const value=${input};const isString=typeof value==='string';if(value===undefined){if(isString)cp.exec(${secret});}`
 ])noFacts(run(source));
 assert.deepEqual(roles(run(cp+`const value=${input};if(typeof value==='string'&&value!==''){if(value)cp.exec(${secret});}`)),["shell-command"]);
 noFacts(run(cp+`const value=${input};if(!value){if(value==='nonempty')cp.exec(${secret});}`));
 assert.deepEqual(roles(run(cp+`const value=${input};if(!value){if(value!==undefined)cp.exec(${secret});}`)),["shell-command"]);
});

test("captured Node request handles preserve body aliases, encoding and end-state without transport execution",()=>{
 for(const protocol of ["http","https"]){const source=`const net=require('node:${protocol}');const req=net.request('${protocol}://example.invalid/inert',{method:'POST'});const alias=req;alias.write(${secret},'utf8');req.end();`;assert.deepEqual(roles(run(source,{origin:"secret-context"})),["request-body"]);}
 noFacts(run(`const net=require('https');const req=net.request('https://example.invalid/inert',{method:'POST',headers:{Authorization:${secret}}});req.end('public');`,{origin:"secret-context"}));
 const ended=run(`const net=require('https');const req=net.request('https://example.invalid/inert',{method:'POST'});req.end();req.write(${secret});`,{origin:"secret-context"});noFacts(ended);gap(ended,"invalid-request-state");
 const wrongProtocol=run(`const net=require('https');net.request('http://example.invalid/inert',{method:'POST'}).end(${secret});`,{origin:"secret-context"});noFacts(wrongProtocol);gap(wrongProtocol,"invalid-destination");
 noFacts(run(`const arbitrary={request(){return{write(x){return x;}}}};arbitrary.request().write(${secret});`,{origin:"secret-context"}));
});

test("process/loader/API/prototype rebinding, unknown calls and unsupported callback contracts retain gaps",()=>{
 for(const before of [
  "unknown();", "process.env.INPUT_COMMAND='public';", "process.env={INPUT_COMMAND:'public'};", "cp.exec=other;", "Object.prototype.exec=other;", "JSON.stringify=other;",
  "const require=()=>({exec(){}});", "function require(){return {exec(){}}}", "let process;", "missing;", "eval('inert');", "import('unknown');"
 ]){const r=run(cp+before+`cp.exec(${input});`);noFacts(r);assert.ok(Object.values(r.coverage.gapCounts).some(Boolean),before);}
 const unknownTransform=run(cp+`const cmd=validate(${input});cp.exec(cmd);`);noFacts(unknownTransform);gap(unknownTransform,"unknown-call");
 const toolkit=run("const core=require('@actions/core');"+cp+"cp.exec(core.getInput('command'));");noFacts(toolkit);gap(toolkit,"external-module");
 noFacts(run(cp+`const cmd=${input};for(;;){}cp.exec(cmd);`));
});

test("CJS and ESM relative module functions use only exact captured edges and formats",()=>{
 const helper="module.exports={get(name){return process.env['INPUT_'+name.toUpperCase()];},pass(value){return value;}};";
 const cjs=run(cp+"const helper=require('./helper.js');cp.exec(helper.pass(helper.get('command')));",{sources:{"helper.js":helper},formats:{"helper.js":"cjs"},references:[{from:"main.js",request:"./helper.js",target:"helper.js",kind:"cjs",status:"collected"}]});assert.deepEqual(roles(cjs),["shell-command"]);assert.equal(cjs.facts[0].sourceFile,"helper.js");
 const esm=run("import {exec as launch} from 'node:child_process';import {read} from './helper.mjs';launch(read());",{format:"esm",sources:{"helper.mjs":`export function read(){return ${input};}`},formats:{"helper.mjs":"esm"},references:[{from:"main.js",request:"./helper.mjs",target:"helper.mjs",kind:"esm",status:"collected"}]});assert.deepEqual(roles(esm),["shell-command"]);assert.equal(esm.facts[0].sourceFile,"helper.mjs");
 const missing=run(cp+"const helper=require('./helper.js');cp.exec(helper.get('command'));",{sources:{"helper.js":helper},formats:{"helper.js":"cjs"}});noFacts(missing);gap(missing,"module-edge");assert.equal(missing.coverage.filesParsed,1);
 const wrongFormat=run(cp+"const helper=require('./helper.js');cp.exec(helper.get('command'));",{sources:{"helper.js":helper},references:[{from:"main.js",request:"./helper.js",target:"helper.js",kind:"cjs",status:"collected"}]});noFacts(wrongFormat);gap(wrongFormat,"module-format");
 const throwImport=run(cp+"require('./helper.js');cp.exec("+input+");",{sources:{"helper.js":"throw 'inert';"},formats:{"helper.js":"cjs"},references:[{from:"main.js",request:"./helper.js",target:"helper.js",kind:"cjs",status:"collected"}]});noFacts(throwImport);
});

test("CJS loaders preserve module-specific identity and relative ownership across aliases/exports",()=>{
 const owner="sub/helper.cjs",base={sources:{[owner]:"module.exports=require;"},formats:{[owner]:"cjs"},references:[{from:"main.js",request:"./sub/helper.cjs",target:owner,kind:"cjs",status:"collected"}]};
 const different=run(cp+`const other=require('./sub/helper.cjs');if(other===require)cp.exec(${input});`,base);noFacts(different);
 assert.deepEqual(roles(run(cp+`const other=require('./sub/helper.cjs');if(other!==require)cp.exec(${input});`,base)),["shell-command"]);
 assert.deepEqual(roles(run(cp+`const other=require;if(other===require)cp.exec(${input});`)),["shell-command"]);
 const source=cp+"const other=require('./sub/helper.cjs');const data=other('./data.cjs');cp.exec(data.command);";
 const options=ownedInput=>({sources:{...base.sources,"sub/data.cjs":ownedInput?`module.exports={command:${input}};`:"module.exports={command:'public'};","data.cjs":ownedInput?"module.exports={command:'public'};":`module.exports={command:${input}};`},formats:{...base.formats,"sub/data.cjs":"cjs","data.cjs":"cjs"},references:[...base.references,{from:owner,request:"./data.cjs",target:"sub/data.cjs",kind:"cjs",status:"collected"},{from:"main.js",request:"./data.cjs",target:"data.cjs",kind:"cjs",status:"collected"}]});
 const genuine=run(source,options(true));assert.deepEqual(roles(genuine),["shell-command"]);assert.equal(genuine.facts[0].sourceFile,"sub/data.cjs");noFacts(run(source,options(false)));
 const absent=options(false);absent.references=absent.references.filter(ref=>ref.from!==owner);const missing=run(source,absent);noFacts(missing);gap(missing,"module-edge");
});

test("builtin ESM namespace/default objects stay distinct while genuine named/default API aliases agree",()=>{
 for(const module of ["node:child_process","node:http","node:https"]){const source=`import defaultValue,* as namespace from '${module}';`;const cpImport=module==="node:child_process"?"":"import cp from 'node:child_process';";const launch=module==="node:child_process"?"defaultValue.exec":"cp.exec";
  noFacts(run(source+cpImport+`if(defaultValue===namespace)${launch}(${input});`,{format:"esm"}));
  assert.deepEqual(roles(run(source+cpImport+`if(defaultValue!==namespace)${launch}(${input});`,{format:"esm"})),["shell-command"]);
  assert.deepEqual(roles(run(source+cpImport+`if(defaultValue===namespace.default)${launch}(${input});`,{format:"esm"})),["shell-command"]);
 }
 const genuine=run(`import cp,* as namespace from 'node:child_process';import {exec,default as sameDefault} from 'node:child_process';if(cp.exec===namespace.exec&&exec===cp.exec&&cp===sameDefault)exec(${input});`,{format:"esm"});assert.deepEqual(roles(genuine),["shell-command"]);
 const readonly=run(`import * as namespace from 'node:child_process';namespace.exec=()=>{};namespace.exec(${input});`,{format:"esm"});noFacts(readonly);gap(readonly,"api-rebinding");
});

test("ESM dependencies are evaluated before textually earlier sinks and exports do not cross snapshots",()=>{
 const source=`import {exec} from 'node:child_process';exec(${input});import './missing.mjs';`;
 const missing=run(source,{format:"esm"});noFacts(missing);gap(missing,"module-edge");
 const reexport=run(`import {exec} from 'node:child_process';exec(${input});export {value} from './missing.mjs';`,{format:"esm"});noFacts(reexport);gap(reexport,"module-edge");
 const cycle=run(cp+"require('./helper.js');cp.exec("+input+");",{sources:{"helper.js":"require('./main.js');"},formats:{"helper.js":"cjs"},references:[{from:"main.js",request:"./helper.js",target:"helper.js",kind:"cjs",status:"collected"},{from:"helper.js",request:"./main.js",target:"main.js",kind:"cjs",status:"collected"}]});noFacts(cycle);gap(cycle,"module-cycle");
 const noFormat=snapshot(cp+`cp.exec(${input});`);delete noFormat.moduleFormats;const unknown=analyze(noFormat);noFacts(unknown);gap(unknown,"module-format");
});

test("ESM dependency source order and link failures cannot retain facts from an impossible module evaluation",()=>{
 const sources={
  "state.mjs":`export const data={cmd:${input}};`,
  "redact.mjs":"import {data} from './state.mjs';data.cmd='public';export const value='inert';",
  "sink.mjs":"import {exec} from 'node:child_process';import {data} from './state.mjs';exec(data.cmd);export const value='inert';"
 };
 const references=[
  {from:"main.js",request:"./redact.mjs",target:"redact.mjs",kind:"esm",status:"collected"},
  {from:"main.js",request:"./sink.mjs",target:"sink.mjs",kind:"esm",status:"collected"},
  ...["redact.mjs","sink.mjs"].map(from=>({from,request:"./state.mjs",target:"state.mjs",kind:"esm",status:"collected"}))
 ];
 const options={format:"esm",sources,references,formats:Object.fromEntries(Object.keys(sources).map(file=>[file,"esm"]))};
 noFacts(run("export {value} from './redact.mjs';import './sink.mjs';",options));
 const failing=run("import {missing} from './helper.mjs';",{format:"esm",sources:{"helper.mjs":`import {exec} from 'node:child_process';exec(${input});export const present='inert';`},formats:{"helper.mjs":"esm"},references:[{from:"main.js",request:"./helper.mjs",target:"helper.mjs",kind:"esm",status:"collected"}]});noFacts(failing);gap(failing,"module-edge");
});

test("mutable ESM export specifiers cannot snapshot stale input while const object/function aliases stay live",()=>{
 const edge={from:"main.js",request:"./helper.mjs",target:"helper.mjs",kind:"esm",status:"collected"};
 const options=helper=>({format:"esm",sources:{"helper.mjs":helper},formats:{"helper.mjs":"esm"},references:[edge]});
 for(const helper of [
  `let command=${input};export {command};command='public';`,
  `let command=${input};export {command as default};command='public';`,
  `let command=${input};export {command as named};command='public';`,
  `let command=${input};export {command};export function reset(){command='public';}`
 ]){const name=helper.includes('as default')?'default':helper.includes('as named')?'named':'command';const source=`import {exec} from 'node:child_process';import {${name} as value} from './helper.mjs';exec(value);`;const r=run(source,options(helper));noFacts(r);gap(r,"unsupported-syntax");}
 const mutableReset=run("import {exec} from 'node:child_process';import {command,reset} from './helper.mjs';reset();exec(command);",options(`let command=${input};export {command};export function reset(){command='public';}`));noFacts(mutableReset);gap(mutableReset,"unsupported-syntax");
 for(const helper of [`const command=${input};export {command};`,`export {read};function read(){return ${input};}`]){const isFunction=helper.includes('function read');const r=run(`import {exec} from 'node:child_process';import {${isFunction?'read':'command'}} from './helper.mjs';exec(${isFunction?'read()':'command'});`,options(helper));assert.deepEqual(roles(r),["shell-command"]);}
 const reset=run("import {exec} from 'node:child_process';import {state,reset} from './helper.mjs';reset();exec(state.command);",options(`export const state={command:${input}};export function reset(){state.command='public';}`));noFacts(reset);
 const genuine=run("import {exec} from 'node:child_process';import {read} from './helper.mjs';exec(read());",options(`export function read(){return ${input};}`));assert.deepEqual(roles(genuine),["shell-command"]);
 const forward=run("import {exec} from 'node:child_process';import {command} from './helper.mjs';exec(command);",options(`export {command};const command=${input};`));noFacts(forward);gap(forward,"uninitialized-binding");
});

test("lifecycle roots and invocation contexts stay independent; missing caller/defaults are not literal-clean",()=>{
 const record=snapshot(cp+`cp.exec(${input});`,{invocation:false,roots:[{phase:"main",file:"main.js",line:8},{phase:"pre",file:"pre.js",line:7,conditionUnknown:true},{phase:"post",file:"post.js",line:9}],sources:{"pre.js":cp+`cp.exec(${input});`,"post.js":cp+`cp.exec(${input});`},formats:{"pre.js":"cjs","post.js":"cjs"}});
 const r=analyze(record);assert.deepEqual(new Set(r.facts.map(f=>f.lifecycle)),new Set(["main","pre","post"]));assert.ok(r.facts.every(f=>f.originKind==="caller-unknown"&&f.flow==="may"));
 const literal=structuredClone(record);literal.invocations=snapshot('',{origin:"literal"}).invocations;noFacts(analyze(literal));
 const configured=structuredClone(record);configured.invocations=snapshot('',{origin:"secret-context"}).invocations;assert.ok(analyze(configured).facts.every(f=>f.originKind==="secret-context"));
});

test("unsupported async interleaving, recursion and parse failures cannot become clean or definite facts",()=>{
 const async=run(cp+`let cmd=${input};async function run(){await fetch('https://example.invalid/inert',{method:'POST',body:'public'});cp.exec(cmd);}run();cmd='public';`);noFacts(async);gap(async,"async-contract");
 const awaited=run(`import {exec} from 'node:child_process';async function relay(x){return x;}exec(await relay(${input}));`,{format:"esm"});assert.deepEqual(roles(awaited),["shell-command"]);
 const recursive=run(cp+`function relay(x){return relay(x);}cp.exec(relay(${input}));`);noFacts(recursive);gap(recursive,"recursive-call");
 const parse=run(cp+`cp.exec(${input}); const invalid = ;`);noFacts(parse);gap(parse,"parse-subset");
});

test("hard and lowered source/AST/operation/call/branch/origin/fact budgets discard affected root facts",()=>{
 for(const [key,limit,source]of [
  ["maxFileBytes",16,cp+`cp.exec(${input});`],["maxFileNodes",5,cp+`cp.exec(${input});`],
  ["maxOperations",20,cp+`cp.exec(${input});`+"true;".repeat(30)],
  ["maxCalls",1,cp+`function a(x){return x;}cp.exec(a(a(${input})));`],
  ["maxCallDepth",1,cp+`function a(x){return b(x);}function b(x){return x;}cp.exec(a(${input}));`],
  ["maxBranches",1,cp+`if(process.env.INPUT_FLAG)cp.exec(${input});else cp.exec(${input});`],
  ["maxFacts",1,cp+`cp.exec(${input});cp.exec(${secret});`],
  ["maxOrigins",1,`fetch('https://example.invalid/inert',{method:'POST',body:JSON.stringify({a:${input},b:${secret}})});`]
 ]){const r=run(source,{origin:"secret-context"},{[key]:limit});noFacts(r);assert.ok(Object.values(r.coverage.gapCounts).some(Boolean),key);}
 const chain=Array.from({length:4},(_,i)=>`m${i}.js`),sources=Object.fromEntries(chain.map((f,i)=>[f,i===3?`module.exports=${input};`:`module.exports=require('./${chain[i+1]}');`]));
 const references=[{from:"main.js",request:"./m0.js",target:"m0.js",kind:"cjs",status:"collected"},...chain.slice(0,-1).map((f,i)=>({from:f,request:`./${chain[i+1]}`,target:chain[i+1],kind:"cjs",status:"collected"}))];
 const imports=run(cp+"cp.exec(require('./m0.js'));",{sources,references,formats:Object.fromEntries(chain.map(f=>[f,"cjs"]))},{maxImportDepth:1});noFacts(imports);gap(imports,"import-budget");
 const raised=run(cp+`cp.exec(${input});`,{},{maxFacts:LIMITS.maxFacts+1});noFacts(raised);gap(raised,"invalid-limits");
});

test("core output contains only fixed/hash metadata and original citations, with no source/key/derived value",()=>{
 const source=cp+`cp.exec('INERT_PRIVATE_PREFIX_'+${input});`,record=snapshot(source),r=analyze(record);assert.equal(r.facts.length,1);
 const wire=JSON.stringify(r);for(const marker of [source,"INERT_PRIVATE_PREFIX_","INPUT_COMMAND","inert-metadata-default","inert configured literal"])assert.ok(!wire.includes(marker),marker);
 for(const fact of r.facts){assert.ok(/^[a-f0-9]{64}$/.test(fact.bindingSha256));assert.ok(/^[a-f0-9]{64}$/.test(fact.metadataSHA256));assert.equal(fact.sourceFile,"main.js");assert.equal(fact.sourceLine,1);assert.equal(fact.line,1);}
 assert.equal(r.coverage.complete,false);assert.equal(r.coverage.actualValuesResolved,false);assert.equal(r.coverage.executionObserved,false);assert.equal(r.coverage.installationAuthorized,false);assert.deepEqual(Object.keys(r.coverage.gapCounts),GAP_KINDS);
 assert.deepEqual(analyze(record),r);assert.equal(JSON.stringify(record).includes(source),true);
 const badHash=structuredClone(record);badHash.profiles[0].metadataSHA256=[sha("inert metadata")];const rejected=analyze(badHash);noFacts(rejected);gap(rejected,"invalid-record");
 const badPhase=structuredClone(record);badPhase.profiles[0].roots[0].phase="PRIVATE_UNKNOWN_PHASE";const invalid=analyze(badPhase);noFacts(invalid);gap(invalid,"invalid-record");assert.ok(!JSON.stringify(invalid).includes("PRIVATE_UNKNOWN_PHASE"));
});

test("all families inspect supplied text without filesystem/network/host-env/compiler or target execution",()=>{
 const saved=[],modules=[[require('node:fs'),['readFileSync','openSync','statSync']],[require('node:child_process'),['spawn','exec','execFile','spawnSync','execSync']],[require('node:http'),['request','get']],[require('node:https'),['request','get']],[require('node:net'),['connect','createConnection']]];
 for(const [module,keys]of modules)for(const key of keys){saved.push([module,key,module[key]]);module[key]=()=>assert.fail('core external effect');}
 const previousFetch=globalThis.fetch;globalThis.fetch=()=>assert.fail('core fetch');try{const r=run(cp+`cp.exec(${input});cp.execFile(${input},[]);cp.execFile('sh',['-c',${input}]);fetch('https://example.invalid/inert',{method:'POST',body:${secret}});`,{origin:"secret-context"});assert.deepEqual(new Set(roles(r)),new Set(["shell-command","executable-path","interpreter-code","request-body"]));}finally{globalThis.fetch=previousFetch;for(const [module,key,fn]of saved)module[key]=fn;}
});
