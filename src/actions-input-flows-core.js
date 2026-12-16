"use strict";
// Internal worker-only interpreter. It consumes a collector-verified snapshot;
// this module never reads files, loads audited modules, or executes source.
const acorn=require("./vendor/acorn/acorn");
const crypto=require("node:crypto");
const LIMITS=Object.freeze({maxFiles:100,maxFileBytes:1024*1024,maxSourceBytes:8*1024*1024,maxFileNodes:50000,maxNodes:200000,maxOperations:250000,maxExpressionDepth:128,maxCallDepth:8,maxCalls:128,maxBranches:32,maxOrigins:64,maxFacts:128,maxImportDepth:8,maxProperties:256,maxArrayLength:256,maxPrimitiveBytes:65536,maxHeapObjects:4096,maxBindings:8192,maxModuleReferences:2048});
const GAP_KINDS=Object.freeze(["capture-gap","invalid-record","invalid-limits","source-budget","ast-budget","parse-subset","module-format","module-edge","module-cycle","import-budget","external-module","unsupported-syntax","unsupported-pattern","uninitialized-binding","unknown-binding","immutable-binding","unknown-property","prototype-operation","api-rebinding","unknown-call","callback-contract","async-contract","recursive-call","call-budget","operation-budget","expression-budget","branch-budget","origin-budget","fact-budget","value-budget","invalid-overload","invalid-options","invalid-destination","unknown-input","unknown-transform","invalid-request-state"]);
const OBJECT_PROTOTYPE_KEYS=new Set(["toString","toLocaleString","valueOf","hasOwnProperty","isPrototypeOf","propertyIsEnumerable","__defineGetter__","__defineSetter__","__lookupGetter__","__lookupSetter__"]);
const ARRAY_PROTOTYPE_KEYS=new Set(["at","concat","copyWithin","entries","every","fill","filter","find","findIndex","findLast","findLastIndex","flat","flatMap","forEach","includes","indexOf","join","keys","lastIndexOf","map","pop","push","reduce","reduceRight","reverse","shift","slice","some","sort","splice","toReversed","toSorted","toSpliced","unshift","values","with"]);
const ORIGINS=new Set(["event-untrusted","secret-context","unknown","caller-unknown"]),ROLES=new Set(["shell-command","executable-path","interpreter-code","request-body"]);
const sha=s=>crypto.createHash("sha256").update(s).digest("hex");
function analyzeInputFlowRecord(record,{limits={},largeRootFiles=[]}={}){
 const largeCaps=require("./actions-large-input-flows").LIMITS,largeFiles=new Set(Array.isArray(largeRootFiles)?largeRootFiles:[]);
 const cap={...LIMITS},counts=Object.fromEntries(GAP_KINDS.map(k=>[k,0])),facts=[],seenFacts=new Set(),parsed=new Map(),largeParsed=new Set();
 const coverage={scope:"actions-declared-input-ast-value-flow",complete:false,rootsAnalyzed:0,filesParsed:0,bytesParsed:0,astNodes:0,operations:0,localCalls:0,branchSnapshots:0,factCount:0,largeFilesParsed:0,largeBytesParsed:0,parseNotAttempted:{format:0,size:0,budget:0,source:0},syntaxErrors:0,gapCounts:counts,limits:cap,actualValuesResolved:false,executionObserved:false,installationAuthorized:false};
 let nextId=0,activeContext;
 const gap=kind=>{if(Object.hasOwn(counts,kind))counts[kind]++;};
 const stop=kind=>{gap(kind);const error=new Error("ACTIONS_INPUT_CORE_GAP");error.coreGap=kind;throw error;};
 const tick=()=>{if(++coverage.operations>cap.maxOperations)stop("operation-budget");};
 const rowsLimit=rows=>{coverage.branchSnapshots=Math.max(coverage.branchSnapshots,rows.length);if(rows.length>cap.maxBranches)stop("branch-budget");return rows;};
 const value=(kind,fields={})=>({kind,id:++nextId,origins:[],...(kind==="condition"?{primitiveType:"boolean"}:{}),...fields});
 const scalar=x=>{if(typeof x==="string"&&Buffer.byteLength(x)>cap.maxPrimitiveBytes)stop("value-budget");return value("scalar",{literal:x});};
 const unknown=(origins=[],uncertain=true)=>value("unknown",{origins,uncertain});
 const builtin=(name,target)=>value("builtin",{name,...(target?{target}:{})});
 const union=values=>{const map=new Map();for(const v of values)for(const o of v?.origins||[])map.set(`${o.bindingSha256}:${o.sourceFile}:${o.sourceLine}`,o);if(map.size>cap.maxOrigins)stop("origin-budget");return[...map.values()];};
 // Symbolic transforms preserve value flow, but predicates over their outputs
 // require backward/pure-term relations that are deliberately not assumed.
 const derived=values=>value("data",{origins:union(values),uncertain:values.some(v=>v.uncertain),relationalGap:true});
 function poison(s,kind){gap(kind);s.trusted=false;return unknown();}
 function fresh(){return{envs:new Map(),heap:new Map(),modules:new Map(),loading:new Set(),guards:new Map(),refinements:new Map(),inputs:new Map(),trusted:true,stack:[]};}
 function clone(s){return{envs:new Map([...s.envs].map(([id,e])=>[id,{...e,bindings:new Map([...e.bindings].map(([k,b])=>[k,{...b}]))}])),heap:new Map([...s.heap].map(([id,h])=>[id,{...h,props:new Map(h.props),elements:h.elements?.slice()}])),modules:new Map([...s.modules].map(([k,m])=>[k,{...m}])),loading:new Set(s.loading),guards:new Map(s.guards),refinements:new Map(s.refinements),inputs:new Map(s.inputs),trusted:s.trusted,stack:s.stack.slice()};}
 function frame(s,parent,kind,strict=s.envs.get(parent)?.strict||false){if(s.envs.size>=cap.maxBindings)stop("value-budget");const id=++nextId;s.envs.set(id,{parent,kind,strict,bindings:new Map()});return id;}
 function find(s,env,name){for(let id=env;id;id=s.envs.get(id)?.parent){const e=s.envs.get(id);if(e?.bindings.has(name))return e.bindings.get(name);}return null;}
 function functionFrame(s,env){let id=env;while(s.envs.get(id)?.kind==="block")id=s.envs.get(id).parent;return id;}
 function declare(s,env,name,v,kind="let",initialized=true){const e=s.envs.get(env),old=e.bindings.get(name);if(old){if(kind==="var"&&old.kind==="var")return old;stop("unsupported-pattern");}if([...s.envs.values()].reduce((n,frame)=>n+frame.bindings.size,0)>=cap.maxBindings)stop("value-budget");const b={value:v,kind,initialized};e.bindings.set(name,b);return b;}
 function object(s,props=new Map(),elements){if(props.size>cap.maxProperties||(elements&&elements.length>cap.maxArrayLength))stop("value-budget");if(s.heap.size>=cap.maxHeapObjects)stop("value-budget");const id=++nextId;s.heap.set(id,{kind:"object",props,elements});return value("ref",{ref:id});}
 function heap(s,v){return v?.kind==="ref"?s.heap.get(v.ref):null;}
 function primitive(v){return v?.kind==="scalar";}
 function stringLike(v){return Boolean(v&&((primitive(v)&&typeof v.literal==="string")||(["data","input"].includes(v.kind)&&!v.uncertain&&!["undefined","number","boolean","object"].includes(v.primitiveType))));}
 function keyOf(node,s,env,file){if(!node.computed)return[{s,v:scalar(node.property?.name??node.key?.name??node.key?.value)}];return expr(node.property||node.key,s,env,file,0);}
 function truth(v,s){v=resolve(s,v);if(primitive(v))return Boolean(v.literal);if(["ref","function","builtin","promise","opaque"].includes(v.kind)||v.nonempty)return true;if(v.relationalGap){poison(s,"unknown-transform");return undefined;}const atom=v.condition?.id??v.id,negated=!!v.condition?.negated;if(s.guards.has(atom))return s.guards.get(atom)!==negated;return undefined;}
 // Refinements belong to immutable abstract value IDs, not variable names.
 // Aliases retain IDs; assignment produces/references a new value. An exact
 // undefined branch contributes no serialized source bytes. Numeric/coercive
 // cases outside this typed domain retain a gap rather than guessed provenance.
 function resolve(s,v){const refined=s.refinements.get(v.id);return refined?{...v,...refined,id:v.id,origins:refined.dropOrigins||refined.kind==="scalar"&&refined.literal===undefined?[]:v.origins}:v;}
 function intrinsicTruth(v){if(primitive(v))return Boolean(v.literal);if(v.nonempty||["ref","function","builtin","promise","opaque"].includes(v.kind))return true;return undefined;}
 function refinePredicate(s,p,equal){
  const current=resolve(s,p.target),domain=primitive(current)?[typeof current.literal]:current.primitiveType?.split("-or-");let patch={};
  if(p.mode==="type"){
   if(!domain){poison(s,"unknown-transform");return true;}const remaining=domain.filter(t=>equal?t===p.expected:t!==p.expected);if(!remaining.length)return false;
   patch.primitiveType=remaining.join("-or-");if(remaining.length===1&&remaining[0]==="undefined")Object.assign(patch,{kind:"scalar",literal:undefined});
   if(remaining.length===1&&remaining[0]==="number"&&p.target.primitiveType==="string-or-number")poison(s,"unknown-transform");
  }else if(equal){
   if(primitive(current)&&current.literal!==p.expected||domain&&!domain.includes(typeof p.expected)||current.excludedEmpty&&p.expected===""||current.nonempty&&p.expected==="")return false;
   patch={kind:"scalar",literal:p.expected,primitiveType:typeof p.expected};
  }else{
   if(primitive(current)&&current.literal===p.expected)return false;
   if(p.expected===undefined&&domain){const remaining=domain.filter(t=>t!=="undefined");if(!remaining.length)return false;patch.primitiveType=remaining.join("-or-");}
   if(p.expected==="")patch.excludedEmpty=true;
  }
  const refined={...(s.refinements.get(p.target.id)||{}),...patch};
  if((refined.primitiveType||current.primitiveType)==="string"&&(refined.excludedEmpty||current.excludedEmpty))refined.nonempty=true;
  const candidate={...current,...refined},intrinsic=intrinsicTruth(candidate);
  if(s.guards.has(p.target.id)&&intrinsic!==undefined&&s.guards.get(p.target.id)!==intrinsic)return false;
  s.refinements.set(p.target.id,refined);return true;
 }
 function branch(row,wanted){const known=truth(row.v,row.s);if(known!==undefined&&known!==wanted)return null;const s=clone(row.s),condition=row.v.condition;if(known===undefined)s.guards.set(condition?.id??row.v.id,wanted!==!!condition?.negated);if(condition?.predicate&&!refinePredicate(s,condition.predicate,wanted!==!!condition.negated))return null;return s;}
 function comparison(target,literal,op,s){if(target.relationalGap||target.kind==="type-query"&&target.target.relationalGap)return poison(s,"unknown-transform");const negative=["!==","!="].includes(op);const token=typeof literal.literal+":"+String(literal.literal);if(target.kind==="type-query"){if(!target.possibleTypes.includes(literal.literal))return scalar(negative);return value("condition",{condition:{id:`type:${target.target.id}:${token}`,negated:negative,predicate:{mode:"type",target:target.target,expected:literal.literal}}});}return value("condition",{condition:{id:`equal:${target.id}:${token}`,negated:negative,predicate:{mode:"equal",target,expected:literal.literal}}});}
 function originsFor(key,node,file,s){const binding=activeContext.bindings.get(key);if(!binding){gap("unknown-input");return unknown();}if(binding.origin==="literal")return scalar(binding.literal);let base=s.inputs.get(key);if(!base){base=value("input",{primitiveType:"string-or-undefined"});s.inputs.set(key,base);}return resolve(s,{...base,origins:[{originKind:binding.origin,bindingSha256:binding.bindingSha256,inputHash:binding.inputHash,sourceFile:file,sourceLine:node.loc.start.line}]});}
 function getProperty(o,key,s,node,file){
  o=resolve(s,o);if(typeof key!=="string"&&typeof key!=="number")return poison(s,"unknown-property");key=String(key);
  if(["__proto__","prototype","constructor"].includes(key))return poison(s,"prototype-operation");
  if(o.kind==="builtin"){
   if(!s.trusted)return unknown();
   if(o.name.startsWith("namespace.")){const base=o.name.slice(10);return key==="default"?builtin(base):getProperty(builtin(base),key,s,node,file);}
   if(o.name==="global"&&["process","fetch","JSON","String","console"].includes(key))return builtin(key);
   if(o.name==="process"&&key==="env")return builtin("env");
   if(o.name==="env")return originsFor(key,node,file,s);
   if(o.name==="cp"&&["exec","execSync","execFile","execFileSync","spawn","spawnSync"].includes(key))return builtin("cp."+key);
   if(["http","https"].includes(o.name)&&key==="request")return builtin(o.name+".request");
   if(o.name==="JSON"&&key==="stringify")return builtin("json");
   if(o.name==="console"&&["log","warn","error","info","debug"].includes(key))return builtin("console."+key);
  }
  const h=heap(s,o);
  if(h){if(h.unknown)return unknown();if(h.kind==="cjs-module")return key==="exports"?resolve(s,h.props.get("exports")):poison(s,"unknown-property");if(h.kind==="request")return ["write","end","setHeader"].includes(key)?builtin("request."+key,o):poison(s,"unknown-property");if(h.elements&&/^(0|[1-9][0-9]*)$/.test(key))return resolve(s,h.elements[Number(key)]||scalar(undefined));if(key==="length"&&h.elements)return scalar(h.elements.length);if(h.props.has(key))return resolve(s,h.props.get(key));if(OBJECT_PROTOTYPE_KEYS.has(key)||h.elements&&ARRAY_PROTOTYPE_KEYS.has(key))return poison(s,"prototype-operation");return scalar(undefined);}
  if((stringLike(o)||primitive(o)&&typeof o.literal==="string")&&["trim","toUpperCase","toLowerCase","concat"].includes(key)){if(o.primitiveType==="string-or-undefined"&&!refinePredicate(s,{mode:"type",target:o,expected:"string"},true))return poison(s,"unknown-property");return builtin("string."+key,resolve(s,o));}
  return poison(s,"unknown-property");
 }
 // Ordinary functions and the CJS wrapper have an unmodeled implicit arguments
 // object. Do not fall through that boundary to an outer binding or self-name.
 // Explicit parameters and nearer block/arrow bindings remain ordinary locals.
 function argumentsBlocked(s,env){for(let id=env;id;id=s.envs.get(id)?.parent){const e=s.envs.get(id);if(e.argumentsBarrier)return true;if(e.bindings.has("arguments"))return false;}return false;}
 function lookup(s,env,name){if(name==="arguments"&&argumentsBlocked(s,env))return poison(s,"unknown-binding");const b=find(s,env,name);if(b){if(!b.initialized){return poison(s,"uninitialized-binding");}return resolve(s,b.value);}if(name==="undefined")return scalar(undefined);if(name==="NaN")return scalar(NaN);if(name==="Infinity")return scalar(Infinity);if(s.trusted&&["process","fetch","JSON","String","console","globalThis","global"].includes(name))return builtin(["globalThis","global"].includes(name)?"global":name);return poison(s,"unknown-binding");}
 function emit(v,role,node,file,s){v=resolve(s,v);if(!ROLES.has(role)||v.uncertain||!s.trusted)return;for(const o of v.origins){if(!ORIGINS.has(o.originKind)||(role==="request-body"&&o.originKind!=="secret-context"))continue;const fact={file,index:node.start,line:node.loc.start.line,sourceFile:o.sourceFile,sourceLine:o.sourceLine,metadataSHA256:activeContext.profile.metadataSHA256,lifecycle:activeContext.root.phase,sinkRole:role,originKind:o.originKind,inputHash:o.inputHash,bindingSha256:o.bindingSha256,...(activeContext.invocation?.invocationHash?{invocationHash:activeContext.invocation.invocationHash}:{}),flow:"may"};const key=JSON.stringify(fact);if(seenFacts.has(key))continue;if(facts.length>=cap.maxFacts)stop("fact-budget");seenFacts.add(key);facts.push(fact);}}
 function identifiers(pattern,out=[]){if(!pattern)return out;if(pattern.type==="Identifier")out.push(pattern.name);else if(pattern.type==="AssignmentPattern")identifiers(pattern.left,out);else if(pattern.type==="ObjectPattern")for(const p of pattern.properties)identifiers(p.value||p.argument,out);else if(pattern.type==="ArrayPattern")for(const p of pattern.elements)identifiers(p,out);else stop("unsupported-pattern");return out;}
 function ownStrict(body){for(const n of body||[]){if(typeof n.directive!=="string")return false;if(n.directive==="use strict")return true;}return false;}
 function functionValue(node,s,env,file){return value("function",{node,env,file,strict:s.envs.get(env)?.strict||node.body.type==="BlockStatement"&&ownStrict(node.body.body)});}
 function predeclare(body,s,env,file){
  for(const statement of body){tick();const node=statement.type==="ExportNamedDeclaration"||statement.type==="ExportDefaultDeclaration"?statement.declaration:statement;if(!node)continue;
   if(node.type==="ClassDeclaration")stop("unsupported-syntax");
   if(node.type==="FunctionDeclaration"){if(!node.id)continue;declare(s,env,node.id.name,functionValue(node,s,env,file),"function");}
   else if(node.type==="VariableDeclaration"){if(!["let","const","var"].includes(node.kind))stop("unsupported-syntax");for(const d of node.declarations)for(const name of identifiers(d.id)){const target=node.kind==="var"?functionFrame(s,env):env;if(s.envs.get(target).bindings.has(name)&&node.kind!=="var")stop("unsupported-pattern");if(!s.envs.get(target).bindings.has(name))declare(s,target,name,node.kind==="var"?scalar(undefined):unknown(),node.kind,node.kind==="var");}}
   else if(node.type==="ImportDeclaration")for(const spec of node.specifiers)declare(s,env,spec.local.name,unknown(),"const",false);
  }
  // Function-scoped var declarations in nested blocks are hoisted too.
  const direct=new Set(body.map(n=>n.declaration||n));const todo=body.slice();while(todo.length){tick();const n=todo.pop();if(n?.type==="FunctionDeclaration"&&!direct.has(n)&&!s.envs.get(env).strict)stop("unsupported-syntax");if(!n||n.type?.includes("Function"))continue;if(n.type==="VariableDeclaration"&&n.kind==="var")for(const d of n.declarations)for(const name of identifiers(d.id)){const target=functionFrame(s,env);if(!s.envs.get(target).bindings.has(name))declare(s,target,name,scalar(undefined),"var");}for(const [k,v]of Object.entries(n)){if(["loc","start","end"].includes(k))continue;if(Array.isArray(v)){for(const child of v)if(child&&typeof child.type==="string")todo.push(child);}else if(v&&typeof v.type==="string")todo.push(v);}}
 }
 function bind(pattern,v,s,env,file,kind="let",initialize=true){
  tick();v=resolve(s,v);if(pattern.type==="Identifier"){const target=kind==="var"?functionFrame(s,env):env;let b=s.envs.get(target).bindings.get(pattern.name);if(!b)b=declare(s,target,pattern.name,unknown(),kind,false);if(b.initialized&&["const","function"].includes(b.kind)&&!initialize){poison(s,"immutable-binding");return[{s,v:unknown()}];}b.value=v;b.initialized=true;return[{s,v}];}
  if(pattern.type==="AssignmentPattern"){if(primitive(v)&&v.literal!==undefined)return bind(pattern.left,v,s,env,file,kind,initialize);if(primitive(v))return flat(expr(pattern.right,s,env,file,0),r=>bind(pattern.left,r.v,r.s,env,file,kind,initialize));if(nonNull(v))return bind(pattern.left,v,s,env,file,kind,initialize);poison(s,"unknown-transform");return bind(pattern.left,unknown(v.origins),s,env,file,kind,initialize);}
  if(pattern.type==="ObjectPattern"){let rows=[{s,v}];for(const p of pattern.properties){if(p.type!=="Property"||p.kind!=="init"||p.method||p.computed&&p.key.type!=="Literal")return[{s:poisonState(s,"unsupported-pattern"),v:unknown()}];const key=p.computed?p.key.value:p.key.name??p.key.value;rows=flat(rows,r=>bind(p.value,getProperty(v,key,r.s,p,file),r.s,env,file,kind,initialize));}return rows;}
  if(pattern.type==="ArrayPattern"){const h=heap(s,v);if(!h?.elements)return[{s:poisonState(s,"unsupported-pattern"),v:unknown()}];let rows=[{s,v}];for(let i=0;i<pattern.elements.length;i++)if(pattern.elements[i])rows=flat(rows,r=>bind(pattern.elements[i],heap(r.s,v)?.elements?.[i]||scalar(undefined),r.s,env,file,kind,initialize));return rows;}
  return[{s:poisonState(s,"unsupported-pattern"),v:unknown()}];
 }
 function poisonState(s,kind){poison(s,kind);return s;}
 function flat(rows,fn){const out=[];for(const row of rows){if(row.control){out.push(row);continue;}out.push(...fn(row));if(out.length>cap.maxBranches)stop("branch-budget");}return rowsLimit(out);}
 function argumentsOf(nodes,s,env,file,depth){let rows=[{s,values:[]}];for(const node of nodes){if(node.type==="SpreadElement")return[{s:poisonState(s,"unsupported-syntax"),values:[unknown()]}];const next=[];for(const r of rows){if(r.control){next.push(r);continue;}for(const e of expr(node,r.s,env,file,depth+1)){if(e.control){next.push(e);continue;}next.push({s:e.s,values:[...r.values,e.v]});}}rows=rowsLimit(next);}return rows;}
 function parse(file){if(parsed.has(file))return parsed.get(file);if(coverage.astNodes>=cap.maxNodes){coverage.parseNotAttempted.budget++;stop("ast-budget");}const source=record.sources[file],format=formats.get(file);if(!["cjs","esm"].includes(format)){coverage.parseNotAttempted.format++;gap("module-format");parsed.set(file,null);return null;}if(typeof source!=="string"){coverage.parseNotAttempted.source++;gap("module-edge");parsed.set(file,null);return null;}const size=Buffer.byteLength(source);if(size>(largeFiles.has(file)?largeCaps.maxFileBytes:cap.maxFileBytes)){coverage.parseNotAttempted.size++;stop("source-budget");}if(coverage.bytesParsed+size>cap.maxSourceBytes||coverage.filesParsed>=cap.maxFiles){coverage.parseNotAttempted.budget++;stop("source-budget");}coverage.filesParsed++;coverage.bytesParsed+=size;if(largeFiles.has(file)&&!largeParsed.has(file)){largeParsed.add(file);coverage.largeFilesParsed++;coverage.largeBytesParsed+=size;}let ast;try{ast=acorn.parse(source,{ecmaVersion:"latest",sourceType:format==="esm"?"module":"script",allowHashBang:true,allowReturnOutsideFunction:format==="cjs",locations:true});}catch{coverage.syntaxErrors++;gap("parse-subset");parsed.set(file,null);return null;}let count=0;const stack=[{node:ast,depth:0}];while(stack.length){const {node,depth}=stack.pop();if(["ImportDeclaration","ExportNamedDeclaration","ExportAllDeclaration"].includes(node.type)&&(node.attributes?.length||node.assertions?.length))stop("unsupported-syntax");if(node.type==="VariableDeclaration"&&!["let","const","var"].includes(node.kind))stop("unsupported-syntax");if(++count>cap.maxFileNodes||++coverage.astNodes>cap.maxNodes||depth>cap.maxExpressionDepth)stop("ast-budget");for(const [key,v]of Object.entries(node)){if(["loc","start","end"].includes(key))continue;if(Array.isArray(v)){for(const child of v)if(child&&typeof child.type==="string")stack.push({node:child,depth:depth+1});}else if(v&&typeof v.type==="string")stack.push({node:v,depth:depth+1});}}const result={ast,format};parsed.set(file,result);return result;}
 function builtinModule(name){if(["node:child_process","child_process"].includes(name))return builtin("cp");if(["node:http","http"].includes(name))return builtin("http");if(["node:https","https"].includes(name))return builtin("https");return null;}
 function load(from,request,kind,s,depth){const native=builtinModule(request);if(native)return[{s,v:kind==="esm"?builtin("namespace."+native.name):native}];if(typeof request!=="string"||!request.startsWith("."))return[{s:poisonState(s,"external-module"),v:unknown()}];const edges=(record.moduleReferences||[]).filter(e=>e.from===from&&e.request===request&&e.kind===kind);if(edges.length!==1||edges[0].status!=="collected"||typeof edges[0].target!=="string"||!Object.hasOwn(record.sources,edges[0].target))return[{s:poisonState(s,"module-edge"),v:unknown()}];const target=edges[0].target;if(formats.get(target)!==(kind==="cjs"?"cjs":"esm"))return[{s:poisonState(s,"module-format"),v:unknown()}];return module(target,s,depth+1);}
 function module(file,s,depth=0){
  tick();if(depth>cap.maxImportDepth||s.loading.size>cap.maxImportDepth)stop("import-budget");if(s.loading.has(file))return[{s:poisonState(s,"module-cycle"),v:unknown()}];if(s.modules.has(file)){const m=s.modules.get(file);return[{s,v:m.format==="cjs"?resolve(s,heap(s,m.module).props.get("exports")):m.namespace}];}const source=parse(file);if(!source){s.trusted=false;return[{s,v:unknown()}];}
  const env=frame(s,null,"program",source.format==="esm"||ownStrict(source.ast.body)),exports=object(s),mod=object(s,new Map([["exports",exports]]));heap(s,mod).kind="cjs-module";s.envs.get(env).argumentsBarrier=source.format==="cjs";if(source.format==="esm")heap(s,exports).readonly=true;s.modules.set(file,{format:source.format,module:mod,namespace:exports});s.loading.add(file);
  if(source.format==="cjs"){declare(s,env,"require",value("builtin",{name:"require",owner:file}),"parameter");declare(s,env,"module",mod,"parameter");declare(s,env,"exports",exports,"parameter");declare(s,env,"this",exports,"parameter");declare(s,env,"__dirname",value("data",{primitiveType:"string",nonempty:true}),"parameter");declare(s,env,"__filename",value("data",{primitiveType:"string",nonempty:true}),"parameter");}else declare(s,env,"this",scalar(undefined),"const");
  predeclare(source.ast.body,s,env,file);
  let rows=[{s,v:scalar(undefined)}];
  // ESM imports run before the module body, even when textually below a sink.
  if(source.format==="esm")for(const node of source.ast.body){
   if(node.type==="ExportAllDeclaration")stop("unsupported-syntax");
   if(node.type!=="ImportDeclaration"&&!(node.type==="ExportNamedDeclaration"&&node.source))continue;
   rows=flat(rows,r=>flat(load(file,node.source.value,"esm",r.s,depth),loaded=>{
    if(!loaded.s.trusted)stop("module-edge");
    if(node.type==="ImportDeclaration")for(const spec of node.specifiers){
     let v=loaded.v;const native=builtinModule(node.source.value);
     if(spec.type==="ImportSpecifier"){const key=spec.imported.name??spec.imported.value;if(!native&&!heap(loaded.s,v)?.props.has(key))stop("module-edge");v=getProperty(v,key,loaded.s,spec,file);}
     else if(spec.type==="ImportDefaultSpecifier"){if(!native&&!heap(loaded.s,v)?.props.has("default"))stop("module-edge");v=native||getProperty(v,"default",loaded.s,spec,file);}
     if(!loaded.s.trusted)stop("module-edge");const b=find(loaded.s,env,spec.local.name);b.value=v;b.initialized=true;
    }
    else for(const spec of node.specifiers){if(builtinModule(node.source.value)){getProperty(loaded.v,spec.local.name,loaded.s,spec,file);if(!loaded.s.trusted)stop("module-edge");}else if(!heap(loaded.s,loaded.v)?.props.has(spec.local.name))stop("module-edge");}
    return[{s:loaded.s,v:scalar(undefined)}];
   }));
  }
  rows=flat(rows,r=>statements(source.ast.body,r.s,env,file,depth));
  return rows.map(r=>{r.s.loading.delete(file);const m=r.s.modules.get(file);return{s:r.s,v:m.format==="cjs"?resolve(r.s,heap(r.s,m.module).props.get("exports")):m.namespace,...(r.control==="throw"?{control:"throw"}:{})};});
 }
 let formats;
 try{
  if(!limits||typeof limits!=="object"||Array.isArray(limits)||Object.keys(limits).some(k=>!Object.hasOwn(cap,k)))stop("invalid-limits");for(const [key,n]of Object.entries(limits)){if(!Number.isSafeInteger(n)||n<1||n>cap[key])stop("invalid-limits");cap[key]=n;}
  if(!record||typeof record!=="object"||!record.sources||!Array.isArray(record.profiles)||!Array.isArray(record.invocations)||record.profiles.length>32||record.invocations.length>128||Object.keys(record.sources).length>100)stop("invalid-record");
  if((record.moduleReferences||[]).length>cap.maxModuleReferences)stop("source-budget");
  const formatRows=record.moduleFormats||[];formats=new Map(formatRows.map(row=>[row.file,row.format]));if(formats.size!==formatRows.length)stop("invalid-record");
  const hashes=/^[a-f0-9]{64}$/,isHash=v=>typeof v==="string"&&hashes.test(v);if(new Set(record.profiles.map(p=>p.metadataFile)).size!==record.profiles.length||record.profiles.some(p=>!isHash(p.metadataSHA256)||!Array.isArray(p.inputs)||p.inputs.some(i=>!isHash(i.inputHash)))||record.invocations.some(i=>!isHash(i.invocationHash)||!Array.isArray(i.bindings)))stop("invalid-record");
  if(!Array.isArray(largeRootFiles)||largeFiles.size!==largeRootFiles.length||largeFiles.size>largeCaps.maxFiles||largeRootFiles.some(file=>typeof file!=="string"||!Object.hasOwn(record.sources,file)||typeof record.sources[file]!=="string"||Buffer.byteLength(record.sources[file])>largeCaps.maxFileBytes||!record.profiles.some(profile=>profile.roots?.some(root=>root.file===file)))||largeRootFiles.reduce((sum,file)=>sum+Buffer.byteLength(record.sources[file]),0)>largeCaps.maxTotalBytes)stop("invalid-record");
  if(record.gaps?.length)gap("capture-gap");
  for(const profile of record.profiles){if(!Array.isArray(profile.inputs)||profile.inputs.length>64||!Array.isArray(profile.roots)||profile.roots.length>3||profile.roots.some(r=>!["main","pre","post"].includes(r.phase)||typeof r.file!=="string"))stop("invalid-record");const invocations=record.invocations.filter(i=>i.metadataFile===profile.metadataFile);for(const invocation of invocations.length?invocations:[null])for(const root of profile.roots){
   if(coverage.operations>=cap.maxOperations)break;coverage.rootsAnalyzed++;const base=facts.length,before=new Set(seenFacts);const bindings=new Map();for(const declaration of profile.inputs){const configured=invocation?.identityResolved?invocation.bindings.find(b=>b.key===declaration.key):null;if(configured&&(configured.inputHash!==declaration.inputHash||configured.origin==="literal"&&typeof configured.literal!=="string"))stop("invalid-record");const origin=configured?.origin==="literal"?"literal":ORIGINS.has(configured?.origin)?configured.origin:invocation?.identityResolved?"unknown":"caller-unknown";bindings.set(declaration.key,{origin,literal:configured?.literal,inputHash:declaration.inputHash,bindingSha256:sha(`${profile.metadataSHA256}:${invocation?.invocationHash||"unknown"}:${root.phase}:${declaration.inputHash}`)});}activeContext={profile,invocation,root,bindings};
   try{module(root.file,fresh());}catch(error){if(!error.coreGap)gap("unsupported-syntax");facts.length=base;seenFacts.clear();for(const key of before)seenFacts.add(key);}
  }}
 }catch(error){if(!error.coreGap)gap("invalid-record");}
 coverage.factCount=facts.length;return{facts,coverage};
 // Statement/expression/call implementations follow. Function declarations are
 // hoisted by JavaScript; they remain private scanner code, never target eval.
 function expr(node,s,env,file,depth=0,awaited=false){
  tick();if(depth>cap.maxExpressionDepth)stop("expression-budget");if(!node)return[{s,v:scalar(undefined)}];
  switch(node.type){
   case"Literal":return[{s,v:node.regex?poison(s,"unsupported-syntax"):scalar(node.value)}];
   case"Identifier":return[{s,v:lookup(s,env,node.name)}];
   case"ThisExpression":return[{s,v:lookup(s,env,"this")}];
   case"FunctionExpression":case"ArrowFunctionExpression":return[{s,v:functionValue(node,s,env,file)}];
   case"TemplateLiteral":{let rows=[{s,values:[]}];for(let i=0;i<node.quasis.length;i++){rows=rows.map(r=>r.control?r:({...r,values:[...r.values,scalar(node.quasis[i].value.cooked)]}));if(i<node.expressions.length){const next=[];for(const r of rows){if(r.control){next.push(r);continue;}for(const e of expr(node.expressions[i],r.s,env,file,depth+1))next.push(e.control?e:{...e,values:[...r.values,e.v]});}rows=rowsLimit(next);}}return rows.map(r=>r.control?r:({s:r.s,v:concatenate(r.values,r.s)}));}
   case"ArrayExpression":return argumentsOf(node.elements.map(n=>n||{type:"Literal",value:undefined}),s,env,file,depth).map(r=>r.control?r:({s:r.s,v:object(r.s,new Map(),r.values)}));
   case"ObjectExpression":{
    let rows=[{s,v:object(s)}];for(const p of node.properties){if(p.type!=="Property"||p.kind!=="init"||p.computed&&p.key.type!=="Literal")return[{s:poisonState(s,"unsupported-syntax"),v:unknown()}];const key=p.computed?p.key.value:p.key.name??p.key.value;if(["__proto__","prototype","constructor"].includes(String(key)))return[{s:poisonState(s,"prototype-operation"),v:unknown()}];const next=[];for(const r of rows){if(r.control){next.push(r);continue;}for(const e of expr(p.value,r.s,env,file,depth+1)){if(e.control){next.push(e);continue;}const h=heap(e.s,r.v);h.props.set(String(key),e.v);if(h.props.size>cap.maxProperties)stop("value-budget");next.push({s:e.s,v:r.v});}}rows=rowsLimit(next);}return rows;
   }
   case"MemberExpression":if(node.optional)return[{s:poisonState(s,"unsupported-syntax"),v:unknown()}];return flat(expr(node.object,s,env,file,depth+1),o=>flat(keyOf(node,o.s,env,file),k=>[{s:k.s,v:getProperty(o.v,k.v.literal,k.s,node,file)}]));
   case"UnaryExpression":{
    if(!["!","typeof","void","+","-"].includes(node.operator))return[{s:poisonState(s,"unsupported-syntax"),v:unknown()}];return flat(expr(node.argument,s,env,file,depth+1),r=>{if(node.operator==="!"){const t=truth(r.v,r.s);return[{s:r.s,v:t===undefined?value("condition",{condition:{...(r.v.condition||{id:r.v.id}),negated:!r.v.condition?.negated}}):scalar(!t)}];}if(node.operator==="void")return[{s:r.s,v:scalar(undefined)}];if(node.operator==="typeof"){const known=primitive(r.v)?typeof r.v.literal:r.v.primitiveType&&!r.v.primitiveType.includes("-or-")?r.v.primitiveType:r.v.kind==="function"?"function":["ref","promise","opaque"].includes(r.v.kind)?"object":r.v.kind==="builtin"?["global","process","env","cp","http","https","JSON","console"].includes(r.v.name)?"object":"function":undefined;return[{s:r.s,v:known===undefined?(r.v.primitiveType?.includes("-or-")?value("type-query",{primitiveType:"string",nonempty:true,target:r.v,possibleTypes:r.v.primitiveType.split("-or-")}):value("data",{primitiveType:"string",nonempty:true})):scalar(known)}];}if(primitive(r.v)){if(typeof r.v.literal==="bigint")return[{s:r.s,v:poison(r.s,"unknown-transform")}];return[{s:r.s,v:scalar(node.operator==="+"?Number(r.v.literal):-Number(r.v.literal))}];}return[{s:r.s,v:poison(r.s,"unknown-transform")}];});
   }
   case"BinaryExpression":return flat(expr(node.left,s,env,file,depth+1),l=>flat(expr(node.right,l.s,env,file,depth+1),r=>{
    const a=resolve(r.s,l.v),b=resolve(r.s,r.v),op=node.operator;if(op==="+")return[{s:r.s,v:concatenate([a,b],r.s)}];
    if(["===","!==","==","!=","<",">","<=",">="].includes(op)){
     if(primitive(a)&&primitive(b)){const x=a.literal,y=b.literal;let result;switch(op){case"===":result=x===y;break;case"!==":result=x!==y;break;case"==":result=x==y;break;case"!=":result=x!=y;break;case"<":result=x<y;break;case">":result=x>y;break;case"<=":result=x<=y;break;default:result=x>=y;}return[{s:r.s,v:scalar(result)}];}
     if(["===","!==","==","!="].includes(op)&&a.id===b.id&&a.primitiveType&&!a.primitiveType.split("-or-").includes("number"))return[{s:r.s,v:scalar(["===","=="].includes(op))}];
     if(["===","!==","==","!="].includes(op)&&a.id===b.id&&a.primitiveType?.split("-or-").includes("number"))return[{s:r.s,v:poison(r.s,"unknown-transform")}];
     if(["===","!==","==","!="].includes(op)&&a.kind===b.kind&&["ref","function","builtin"].includes(a.kind)){if(a.kind==="builtin"&&a.name!==b.name){const modules=new Set(["cp","http","https","namespace.cp","namespace.http","namespace.https"]);if(modules.has(a.name)&&modules.has(b.name))return[{s:r.s,v:scalar(["!=","!=="].includes(op))}];return[{s:r.s,v:poison(r.s,"unknown-transform")}];}const same=a.kind==="ref"?a.ref===b.ref:a.kind==="function"?a.id===b.id:a.name!=="require"||a.owner===b.owner;return[{s:r.s,v:scalar(["!=","!=="].includes(op)?!same:same)}];}
     if(["===","!==","==","!="].includes(op)&&((primitive(a)&&a.literal==null&&nonNull(b))||(primitive(b)&&b.literal==null&&nonNull(a))))return[{s:r.s,v:scalar(["!=","!=="].includes(op))}];
     if(["===","!=="].includes(op)){
      if([a,b].some(v=>primitive(v)&&typeof v.literal==="number"&&Number.isNaN(v.literal)))return[{s:r.s,v:scalar(op==="!==")}];
      const target=primitive(a)?b:a,literal=primitive(a)?a:b;
      if(primitive(literal)&&["input","data","condition","type-query"].includes(target.kind)){
       const types=target.primitiveType?.split("-or-");if(target.kind!=="type-query"&&types&&!types.includes(typeof literal.literal))return[{s:r.s,v:scalar(op==="!==")}];
       return[{s:r.s,v:comparison(target,literal,op,r.s)}];
      }
     }
     return[{s:r.s,v:poison(r.s,"unknown-transform")}];
    }return[{s:r.s,v:poison(r.s,"unknown-transform")}];
   }));
   case"LogicalExpression":return flat(expr(node.left,s,env,file,depth+1),l=>{const out=[];if(node.operator==="??"){if(primitive(l.v))return l.v.literal==null?expr(node.right,l.s,env,file,depth+1):[l];if(nonNull(l.v))return[l];return[{s:l.s,v:poison(l.s,"unknown-transform")}];}const short=node.operator==="||";if(!["&&","||"].includes(node.operator))return[{s:poisonState(l.s,"unsupported-syntax"),v:unknown()}];const stopped=branch(l,short);if(stopped)out.push({s:stopped,v:l.v});const active=branch(l,!short);if(active)out.push(...expr(node.right,active,env,file,depth+1));return rowsLimit(out);});
   case"ConditionalExpression":return flat(expr(node.test,s,env,file,depth+1),r=>{const out=[];for(const b of [true,false]){const selected=branch(r,b);if(selected)out.push(...expr(b?node.consequent:node.alternate,selected,env,file,depth+1));}return rowsLimit(out);});
   case"SequenceExpression":{let rows=[{s,v:scalar(undefined)}];for(const n of node.expressions)rows=flat(rows,r=>expr(n,r.s,env,file,depth+1));return rows;}
   case"AssignmentExpression":{
    if(!["=","+="].includes(node.operator))return[{s:poisonState(s,"unsupported-syntax"),v:unknown()}];
    if(node.left.type==="Identifier"){const name=node.left.name;if(name==="arguments"&&argumentsBlocked(s,env))return[{s:poisonState(s,"unknown-binding"),v:unknown()}];const b=find(s,env,name),before=b?resolve(s,b.value):undefined;return flat(expr(node.right,s,env,file,depth+1),r=>{const target=find(r.s,env,name);if(!target||["const","function"].includes(target.kind)||!target.initialized)return[{s:poisonState(r.s,target?"immutable-binding":"api-rebinding"),v:unknown()}];const v=node.operator==="+="?concatenate([before,r.v],r.s):r.v;target.value=v;return[{s:r.s,v}];});}
    if(node.left.type==="MemberExpression")return flat(expr(node.left.object,s,env,file,depth+1),o=>flat(keyOf(node.left,o.s,env,file),k=>{const key=k.v.literal,before=node.operator==="+="?getProperty(o.v,key,k.s,node.left,file):scalar(undefined);return flat(expr(node.right,k.s,env,file,depth+1),r=>{if(o.v.kind==="builtin"||typeof key!=="string"&&typeof key!=="number"||["__proto__","prototype","constructor"].includes(String(key)))return[{s:poisonState(r.s,"api-rebinding"),v:unknown()}];const h=heap(r.s,o.v);if(!h||h.kind!=="object"&&!(h.kind==="cjs-module"&&String(key)==="exports")||h.readonly)return[{s:poisonState(r.s,"unknown-property"),v:unknown()}];const v=node.operator==="+="?concatenate([before,r.v],r.s):r.v;if(h.elements&&String(key)==="length"){if(!primitive(v)||!Number.isSafeInteger(v.literal)||v.literal<0||v.literal>cap.maxArrayLength)return[{s:poisonState(r.s,"unknown-property"),v:unknown()}];h.elements.length=v.literal;}else if(h.elements&&/^(0|[1-9][0-9]*)$/.test(String(key))){if(Number(key)>=cap.maxArrayLength)stop("value-budget");h.elements[Number(key)]=v;}else h.props.set(String(key),v);if(h.props.size>cap.maxProperties)stop("value-budget");return[{s:r.s,v}];});}));
    return[{s:poisonState(s,"unsupported-pattern"),v:unknown()}];
   }
   case"CallExpression":{
    if(node.optional)return[{s:poisonState(s,"unsupported-syntax"),v:unknown()}];
    const calleeRows=node.callee.type==="MemberExpression"?flat(expr(node.callee.object,s,env,file,depth+1),o=>flat(keyOf(node.callee,o.s,env,file),k=>[{s:k.s,v:getProperty(o.v,k.v.literal,k.s,node.callee,file),receiver:o.v}])):expr(node.callee,s,env,file,depth+1);
    const out=[];for(const c of calleeRows){if(c.control){out.push(c);continue;}for(const r of argumentsOf(node.arguments,c.s,env,file,depth+1)){if(r.control){out.push(r);continue;}out.push(...call(c.v,r.values,r.s,node,file,depth+1,c.receiver,awaited));}}return rowsLimit(out);
   }
   case"AwaitExpression":return flat(expr(node.argument,s,env,file,depth+1,true),r=>[{s:r.s,v:r.v.kind==="promise"?r.v.inner:r.v}]);
   default:return[{s:poisonState(s,"unsupported-syntax"),v:unknown()}];
  }
 }
 function nonNull(v){return ["ref","function","builtin","promise","opaque"].includes(v.kind)||Boolean(v.primitiveType&&!v.primitiveType.split("-or-").includes("undefined"));}
 function invalidProcessString(v){return v?.nul||primitive(v)&&typeof v.literal==="string"&&v.literal.includes("\0");}
 function concatenate(values,s){values=values.map(v=>resolve(s,v));if(values.every(primitive)){if(values.length===2&&typeof values[0].literal!=="string"&&typeof values[1].literal!=="string")return scalar(values[0].literal+values[1].literal);return scalar(values.map(v=>String(v.literal)).join(""));}if(values.some(v=>!["scalar","input","data"].includes(v.kind)))return poison(s,"unknown-transform");const v=derived(values);v.primitiveType=values.some(x=>primitive(x)&&typeof x.literal==="string"||x.primitiveType==="string")?"string":"string-or-number";v.nul=values.some(invalidProcessString);v.headerControl=values.some(x=>x.headerControl||primitive(x)&&typeof x.literal==="string"&&/[\x00-\x1f\x7f]/.test(x.literal));v.headerWide=values.some(x=>x.headerWide||primitive(x)&&typeof x.literal==="string"&&/[^\x00-\xff]/.test(x.literal));v.headerUncertain=values.some(x=>x.headerUncertain);v.nonempty=v.primitiveType==="string"&&values.some(x=>x.nonempty||primitive(x)&&typeof x.literal==="string"&&x.literal.length>0);return v;}
 function statements(nodes,s,env,file,depth=0){let rows=[{s,v:scalar(undefined)}];for(const n of nodes)rows=flat(rows,r=>statement(n,r.s,env,file,depth+1));return rows;}
 function statement(node,s,env,file,depth=0){
  tick();if(depth>cap.maxExpressionDepth)stop("expression-budget");switch(node.type){
   case"EmptyStatement":case"FunctionDeclaration":case"ImportDeclaration":return[{s,v:scalar(undefined)}];
   case"ExpressionStatement":return expr(node.expression,s,env,file,0);
   case"VariableDeclaration":{if(!["let","const","var"].includes(node.kind))return[{s:poisonState(s,"unsupported-syntax"),v:unknown()}];let rows=[{s,v:scalar(undefined)}];for(const d of node.declarations){if(node.kind==="var"&&!d.init)continue;rows=flat(rows,r=>flat(d.init?expr(d.init,r.s,env,file,0):[{s:r.s,v:scalar(undefined)}],v=>bind(d.id,v.v,v.s,env,file,node.kind)));}return rows;}
   case"BlockStatement":{const local=frame(s,env,"block");predeclare(node.body,s,local,file);return statements(node.body,s,local,file,depth+1);}
   case"IfStatement":return flat(expr(node.test,s,env,file,0),r=>{const out=[];for(const b of [true,false]){const selected=branch(r,b);if(selected)out.push(...(b?statement(node.consequent,selected,env,file,depth+1):node.alternate?statement(node.alternate,selected,env,file,depth+1):[{s:selected,v:scalar(undefined)}]));}return rowsLimit(out);});
   case"ReturnStatement":return flat(expr(node.argument,s,env,file,0),r=>[{...r,control:"return"}]);
   case"ThrowStatement":return flat(expr(node.argument,s,env,file,0),r=>[{...r,control:"throw"}]);
   case"ExportNamedDeclaration":{
    if(node.source)return flat(load(file,node.source.value,"esm",s,0),r=>{const ns=s.modules.get(file)?.namespace;for(const spec of node.specifiers)heap(r.s,ns).props.set(spec.exported.name,getProperty(r.v,spec.local.name,r.s,spec,file));return[{s:r.s,v:scalar(undefined)}];});
    if(node.declaration){const d=node.declaration;if(d.type==="VariableDeclaration"&&d.kind!=="const")return[{s:poisonState(s,"unsupported-syntax"),v:unknown()}];return flat(statement(d,s,env,file,depth+1),r=>{const ns=r.s.modules.get(file).namespace;const names=d.type==="FunctionDeclaration"?[d.id.name]:d.declarations.flatMap(x=>identifiers(x.id));for(const name of names)heap(r.s,ns).props.set(name,lookup(r.s,env,name));return[r];});}
    const ns=s.modules.get(file).namespace;for(const spec of node.specifiers){const binding=find(s,env,spec.local.name);if(!binding||!["const","function"].includes(binding.kind))stop("unsupported-syntax");if(!binding.initialized)stop("uninitialized-binding");heap(s,ns).props.set(spec.exported.name,lookup(s,env,spec.local.name));}return[{s,v:scalar(undefined)}];
   }
   case"ExportDefaultDeclaration":{const d=node.declaration;let rows;if(d.type==="FunctionDeclaration")rows=[{s,v:d.id?lookup(s,env,d.id.name):functionValue(d,s,env,file)}];else rows=expr(d,s,env,file,0);return rows.map(r=>{if(r.control)return r;heap(r.s,r.s.modules.get(file).namespace).props.set("default",r.v);return{s:r.s,v:scalar(undefined)};});}
   default:return[{s:poisonState(s,"unsupported-syntax"),v:unknown()}];
  }
 }
 function invoke(fn,args,s,node,depth,receiver,awaited){
  if(++coverage.localCalls>cap.maxCalls||s.stack.length>=cap.maxCallDepth)stop("call-budget");if(s.stack.includes(fn.node)){poison(s,"recursive-call");return[{s,v:unknown(union(args))}];}if(fn.node.generator||fn.node.async&&!awaited){poison(s,"async-contract");return[{s,v:unknown(union(args))}];}
  if(fn.node.type==="FunctionExpression"&&fn.node.id?.name==="arguments")return[{s:poisonState(s,"unsupported-syntax"),v:unknown(union(args))}];
  // Named expressions own an immutable self-name outside their parameter scope.
  // It must shadow globals without leaking into the enclosing module, while a
  // same-named parameter may still shadow it inside this invocation.
  let parent=fn.env;
  if(fn.node.type==="FunctionExpression"&&fn.node.id){parent=frame(s,fn.env,"block",fn.strict);declare(s,parent,fn.node.id.name,fn,"const");}
  const env=frame(s,parent,"function",fn.strict);s.envs.get(env).argumentsBarrier=fn.node.type!=="ArrowFunctionExpression"&&!fn.node.params.some(p=>identifiers(p).includes("arguments"));s.stack.push(fn.node);declare(s,env,"this",fn.node.type==="ArrowFunctionExpression"?(find(s,fn.env,"this")?resolve(s,find(s,fn.env,"this").value):scalar(undefined)):(receiver||(fn.strict?scalar(undefined):builtin("global"))),"parameter");let rows=[{s,v:scalar(undefined)}];
  for(const p of fn.node.params)for(const name of identifiers(p))declare(s,env,name,unknown(),"parameter",false);
  for(let i=0;i<fn.node.params.length;i++){const p=fn.node.params[i];rows=flat(rows,r=>bind(p,args[i]||scalar(undefined),r.s,env,fn.file,"parameter"));}
  if(fn.node.body.type==="BlockStatement"){for(const row of rows)if(!row.control)predeclare(fn.node.body.body,row.s,env,fn.file);rows=flat(rows,r=>statements(fn.node.body.body,r.s,env,fn.file,depth+1));rows=rows.map(r=>({...r,v:r.control==="return"?r.v:scalar(undefined)}));}else rows=flat(rows,r=>expr(fn.node.body,r.s,env,fn.file,0));
  return rows.map(r=>{r.s.stack.pop();return{s:r.s,v:fn.node.async?value("promise",{inner:r.v}):r.v,...(r.control==="throw"?{control:"throw"}:{})};});
 }
 function plainOptions(v,s,allowed){v=resolve(s,v);const h=heap(s,v);if(!h||h.kind!=="object"||h.elements||h.unknown||[...h.props.keys()].some(k=>!allowed.includes(k)))return null;return new Map([...h.props].map(([key,item])=>[key,resolve(s,item)]));}
 function validHeaders(v,s){if(v===undefined)return true;const props=plainOptions(v,s,[...heap(s,v)?.props.keys()||[]]);if(!props)return false;for(const [key,item]of props){if(!/^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/.test(key)||!stringLike(item)||item.headerControl||item.headerWide||item.headerUncertain||(primitive(item)&&/[\x00-\x1f\x7f]|[^\x00-\xff]/.test(item.literal)))return false;}return true;}
 function destination(v,protocol){if(!primitive(v)||typeof v.literal!=="string"||v.literal.length>4096)return false;try{const u=new URL(v.literal);return["http:","https:"].includes(u.protocol)&&(!protocol||u.protocol===protocol+":")&&!u.username&&!u.password&&!u.port&&Boolean(u.hostname);}catch{return false;}}
 function methodOptions(props,s){const method=props?.get("method");return primitive(method)&&typeof method.literal==="string"&&/^[A-Za-z]+$/.test(method.literal)&&["POST","PUT","PATCH","DELETE"].includes(method.literal.toUpperCase())&&validHeaders(props.get("headers"),s);}
 function flattenJSON(v,s,seen=new Set(),depth=0){tick();v=resolve(s,v);if(primitive(v)&&typeof v.literal==="bigint")return null;if(depth>cap.maxExpressionDepth)stop("expression-budget");if(primitive(v)||["data","input"].includes(v.kind))return{values:[v],known:primitive(v),literal:primitive(v)?v.literal:undefined};const h=heap(s,v);if(!h||h.kind!=="object"||h.unknown||h.props.has("toJSON")||h.props.has("toString")||seen.has(v.ref))return null;seen=new Set(seen);seen.add(v.ref);const values=[],out=h.elements?[]:Object.create(null);let known=true;for(const [key,item]of h.elements?Array.from(h.elements,(item,index)=>[index,item||scalar(undefined)]):h.props){const child=flattenJSON(item,s,seen,depth+1);if(!child)return null;values.push(...child.values);known&&=child.known;out[key]=child.literal;}return{values,known,literal:out};}
 function call(fn,args,s,node,file,depth,receiver,awaited){
  tick();fn=resolve(s,fn);args=args.map(v=>resolve(s,v));if(fn.kind==="function")return invoke(fn,args,s,node,depth,receiver,awaited);
  if(fn.kind!=="builtin"||!s.trusted)return[{s:poisonState(s,"unknown-call"),v:unknown(union(args))}];
  const result=v=>[{s,v}];
  if(fn.name==="require"){if(args.length!==1||!primitive(args[0])||typeof args[0].literal!=="string")return result(poison(s,"module-edge"));if(typeof fn.owner!=="string")return result(poison(s,"module-edge"));return load(fn.owner,args[0].literal,"cjs",s,0);}
  if(fn.name==="json"){if(args.length!==1)return result(poison(s,"invalid-overload"));const tree=flattenJSON(args[0],s);if(!tree)return result(poison(s,"unknown-transform"));if(tree.known)return result(scalar(JSON.stringify(tree.literal)));const v=derived(tree.values);v.primitiveType=args[0].kind==="ref"||args[0].primitiveType&&!args[0].primitiveType.split("-or-").includes("undefined")?"string":"string-or-undefined";v.nonempty=v.primitiveType==="string";v.headerUncertain=true;return result(v);}
  if(fn.name==="String"){if(args.length!==1||!["scalar","data","input"].includes(args[0].kind))return result(poison(s,"unknown-transform"));const v=primitive(args[0])?scalar(String(args[0].literal)):derived(args);v.primitiveType="string";if(!primitive(args[0])){v.nul=invalidProcessString(args[0]);v.headerControl=args[0].headerControl;v.headerWide=args[0].headerWide;v.headerUncertain=args[0].headerUncertain;v.nonempty=args[0].nonempty;}return result(v);}
  if(fn.name.startsWith("console.")){if(args.some(v=>!["scalar","data","input"].includes(v.kind)))return result(poison(s,"unknown-call"));return result(scalar(undefined));}
  if(fn.name.startsWith("string.")){if(!receiver||receiver.id!==fn.target.id)return result(poison(s,"invalid-overload"));const method=fn.name.slice(7);if(method==="concat"){const v=concatenate([fn.target,...args],s);v.primitiveType="string";return result(v);}if(args.length)return result(poison(s,"invalid-overload"));if(primitive(fn.target)){const text=fn.target.literal;return result(scalar(method==="trim"?text.trim():method==="toUpperCase"?text.toUpperCase():text.toLowerCase()));}const v=derived([fn.target]);v.primitiveType="string";v.nul=invalidProcessString(fn.target);v.headerControl=fn.target.headerControl||v.nul;v.headerWide=fn.target.headerWide;v.headerUncertain=fn.target.headerUncertain||method!=="trim";v.nonempty=method!=="trim"&&fn.target.nonempty;return result(v);}
  if(fn.name.startsWith("cp."))return processCall(fn.name.slice(3),args,s,node,file);
  if(fn.name==="fetch"){
   if(args.length!==2||!destination(args[0]))return result(poison(s,"invalid-destination"));const options=plainOptions(args[1],s,["method","body","headers"]);if(!options||!options.has("body")||!methodOptions(options,s)||!stringLike(options.get("body")))return result(poison(s,"invalid-options"));emit(options.get("body"),"request-body",node,file,s);return result(value("promise",{inner:value("opaque")}));
  }
  if(["http.request","https.request"].includes(fn.name)){
   if(args.length!==2||!destination(args[0],fn.name.split(".")[0]))return result(poison(s,"invalid-destination"));const options=plainOptions(args[1],s,["method","headers"]);if(!options||!methodOptions(options,s))return result(poison(s,"invalid-options"));const ref=object(s);const h=heap(s,ref);h.kind="request";h.ended=false;return result(ref);
  }
  if(fn.name.startsWith("request.")){
   const h=heap(s,fn.target);if(!receiver||receiver.kind!=="ref"||receiver.ref!==fn.target.ref||!h||h.kind!=="request"||h.ended)return result(poison(s,"invalid-request-state"));const method=fn.name.slice(8);
   if(method==="setHeader"){if(args.length!==2||!primitive(args[0])||typeof args[0].literal!=="string"||!validHeaders(object(s,new Map([[args[0].literal,args[1]]])),s))return result(poison(s,"invalid-options"));return result(fn.target);}
   if(args.length>2||(args.length===2&&(!primitive(args[1])||!["utf8","utf-8"].includes(args[1].literal)))||(!args.length&&method==="write")||(args.length&&!stringLike(args[0])))return result(poison(s,"invalid-overload"));if(args.length)emit(args[0],"request-body",node,file,s);if(method==="end")h.ended=true;return result(method==="write"?value("condition",{primitiveType:"boolean"}):fn.target);
  }
  return result(poison(s,"unknown-call"));
 }
 function processCall(method,actual,s,node,file){
  const args=actual.slice(),sync=method.endsWith("Sync"),exec=method==="exec"||method==="execSync";let callback=false;
  if(!sync&&["exec","execFile"].includes(method)&&args.at(-1)?.kind==="function"){args.pop();callback=true;}
  if(!args.length||!stringLike(args[0])||invalidProcessString(args[0]))return[{s:poisonState(s,"invalid-overload"),v:unknown()}];
  if(exec){if(args.length>2)return[{s:poisonState(s,"invalid-overload"),v:unknown()}];if(args.length===2){const options=plainOptions(args[1],s,["shell"]);if(!options||(options.has("shell")&&(!primitive(options.get("shell"))||typeof options.get("shell").literal!=="string"||!options.get("shell").literal||invalidProcessString(options.get("shell")))))return[{s:poisonState(s,"invalid-options"),v:unknown()}];}emit(args[0],"shell-command",node,file,s);}
  else{
   let argv=[],options=new Map();if(args.length>3)return[{s:poisonState(s,"invalid-overload"),v:unknown()}];
   if(args[1]){const h=heap(s,args[1]);if(h?.elements){argv=Array.from(h.elements,item=>item?resolve(s,item):scalar(undefined));if(args[2])options=plainOptions(args[2],s,["shell"]);}else{options=plainOptions(args[1],s,["shell"]);if(args[2])return[{s:poisonState(s,"invalid-overload"),v:unknown()}];}}
   if(!options||argv.some(v=>!stringLike(v)||invalidProcessString(v))||(options.has("shell")&&(!primitive(options.get("shell"))||typeof options.get("shell").literal!=="boolean")))return[{s:poisonState(s,"invalid-options"),v:unknown()}];
   emit(args[0],"executable-path",node,file,s);
   if(options.get("shell")?.literal===true)for(const item of [args[0],...argv])emit(item,"shell-command",node,file,s);
   else if(primitive(args[0])){
    const program=args[0].literal;const supported={sh:["-c"],bash:["-c"],node:["-e","--eval"],python3:["-c"]},name=/^(?:(?:\/usr)?\/bin\/)?(sh|bash|node|python3)$/.exec(program)?.[1];
    if(name&&argv.length>=2&&primitive(argv[0])&&supported[name].includes(argv[0].literal))emit(argv[1],"interpreter-code",node,file,s);
   }
  }
  if(callback)poison(s,"callback-contract");return[{s,v:value("opaque")}];
 }
}
module.exports={analyzeInputFlowRecord,LIMITS,GAP_KINDS};
