"use strict";
// Private bounded abstract transfer. It never runs Rust or performs target IO.
const crypto=require("node:crypto");
const INTEGERS=require("./rust-integers");
const {parseRustUnit,fail}=require("./rust-flow-ir");
const LIMITS=Object.freeze({maxPaths:16,maxCallDepth:4,maxCallContexts:32,maxSteps:4096,maxTotalSteps:65536,maxFacts:128,maxEvaluationDepth:32,maxBorrowFrames:32,maxBorrowOwners:128});
const hash=s=>crypto.createHash("sha256").update(s).digest("hex");
const val=(type,extra={})=>({type,origins:[],...extra});
const unit=()=>val("unit");
const copy=value=>({...value,origins:value.origins.map(o=>({...o})),...(value.arguments?{arguments:value.arguments.map(o=>({...o}))}:{})});
const clone=state=>({vars:new Map([...state.vars].map(([id,b])=>[id,{...b,value:b.value&&copy(b.value)}])),guards:new Map(state.guards),borrowFrames:(state.borrowFrames||[]).map(f=>({id:f.id,owners:new Set(f.owners)}))});
const isReference=t=>["ref-str","ref-String","ref-OsString"].includes(t);
const isCopy=t=>["str","bool","unit",...INTEGERS.TYPES].includes(t)||isReference(t);
const view=value=>isReference(value.type)?{...copy(value),type:value.type.slice(4)}:value;
function analyzeRustFlow(text,{allowProcMacro=false,work={steps:0,facts:0}}={}){
 const ir=parseRustUnit(text,{allowProcMacro}),facts=[],dedup=new Set();let steps=0,calls=0,nextAtom=0,nextBorrowFrame=0,validation=true,currentFunction;
 const tick=()=>{if(++steps>LIMITS.maxSteps||++work.steps>LIMITS.maxTotalSteps)fail("transfer-budget");};
 const cap=rows=>{if(rows.length>LIMITS.maxPaths)fail("path-budget");return rows;};
 const typeOf=rows=>{const types=new Set(rows.filter(r=>!r.exit).map(r=>r.value.type));if(types.size>1)fail("branch-type-mismatch");};
 const pathLiteral=v=>{if(v.type!=="str"||typeof v.text!=="string"||!v.text||v.text.length>4096||/[\x00-\x1f\x7f]/.test(v.text))fail("unsupported-literal-path");return hash(v.text);};
 const requireType=(v,t)=>{if(v.type!==t)fail("type-mismatch");};
 function emit(value,node,sinkKind,extra={}){
  if(validation)return;
  for(const origin of value.origins){const fact={line:node.line,index:node.index,...origin,sinkKind,...extra},key=JSON.stringify(fact);if(dedup.has(key))continue;if(work.facts+facts.length>=LIMITS.maxFacts)fail("fact-budget");dedup.add(key);facts.push(fact);}
 }
 // Every body is checked; the entrypoint call graph must also be acyclic/bounded.
 const edges=new Map([...ir.functions.keys()].map(n=>[n,new Set()]));
 function visit(node,owner){if(!node||typeof node!=="object")return;if(node.kind==="call"){if(!ir.functions.has(node.name))fail("unknown-local-call");if(ir.functions.get(node.name).macro||node.name==="main")fail("unsupported-entry-call");edges.get(owner).add(node.name);}for(const [key,value]of Object.entries(node)){if(["binding","bindings","parameters"].includes(key))continue;if(Array.isArray(value))value.forEach(v=>visit(v,owner));else if(value&&typeof value==="object")visit(value,owner);}}
 for(const fn of ir.functions.values())visit(fn.body,fn.name);
 function graph(name,stack=[]){if(stack.includes(name))fail("recursive-call");if(stack.length>=LIMITS.maxCallDepth)fail("call-depth-budget");for(const callee of edges.get(name))graph(callee,[...stack,name]);}
 for(const name of ir.functions.keys())graph(name);
 function boolValue(v,state){requireType(v,"bool");if(typeof v.known==="boolean")return v.known;if(state.guards.has(v.atom))return state.guards.get(v.atom)!==!!v.negated;return undefined;}
 function choose(row,truth){const v=row.value;requireType(v,"bool");if(validation)return clone(row.state);const known=boolValue(v,row.state);if(known!==undefined)return known===truth?clone(row.state):null;const state=clone(row.state);state.guards.set(v.atom,truth!==!!v.negated);return state;}
 function borrowed(state,id){return(state.borrowFrames||[]).some(frame=>frame.owners.has(id));}
 function variable(node,state,mode){const entry=state.vars.get(node.binding.id);if(!entry||!entry.initialized||entry.moved)fail("unavailable-binding");if(entry.value.type==="macro-input"&&mode!=="return")fail("unsupported-macro-input-use");const value=copy(entry.value);if(mode!=="borrow"&&!isCopy(value.type)&&borrowed(state,node.binding.id))fail("borrowed-owner-use");if(!isCopy(value.type)&&mode!=="borrow"&&mode!=="mutable")entry.moved=true;return value;}
 // A frame holds immediate argument loans through all later argument evaluation
 // and the callee. It cannot escape into a stored reference or returned value.
 function evaluateArgs(nodes,state,depth,mode="move"){
  state=clone(state);const frame=++nextBorrowFrame;state.borrowFrames.push({id:frame,owners:new Set()});if(state.borrowFrames.length>LIMITS.maxBorrowFrames)fail("borrow-frame-budget");
  let rows=[{state,values:[],frame}];for(const node of nodes){const next=[];for(const row of rows)for(const r of expr(node,row.state,mode,depth)){if(r.exit)fail("unsupported-return-in-argument");next.push({state:r.state,values:[...row.values,r.value],frame});}rows=cap(next);}return rows;
 }
 function releaseFrame(state,id){if(state.borrowFrames?.at(-1)?.id!==id)fail("invalid-borrow-frame");state.borrowFrames.pop();return state;}
 function parameter(value,type){
  if(type==="ref-str"&&["str","ref-str","ref-String"].includes(value.type))return{...copy(value),type};
  requireType(value,type);return value;
 }
 function expr(node,state,mode="move",depth=0){
  tick();if(depth>LIMITS.maxEvaluationDepth)fail("evaluation-depth-budget");
  if(node.kind==="literal")return[{state,value:val(node.type,node.type==="str"?{text:node.value}:node.type==="bool"?{known:node.value}:INTEGERS.TYPES.includes(node.type)?{integer:node.value}:{})}];
  if(node.kind==="var")return[{state,value:variable(node,state,mode)}];
  if(node.kind==="borrow"){
   const value=variable(node,state,"borrow"),frame=state.borrowFrames?.at(-1);if(!frame||!["String","OsString"].includes(value.type))fail("unsupported-local-borrow");
   frame.owners.add(node.binding.id);if(frame.owners.size>LIMITS.maxBorrowOwners)fail("borrow-owner-budget");return[{state,value:{...value,type:"ref-"+value.type}}];
  }
  if(node.kind==="not")return expr(node.value,state,"move",depth+1).map(r=>{if(r.exit)fail("unsupported-return-in-not");requireType(r.value,"bool");return{...r,value:typeof r.value.known==="boolean"?val("bool",{known:!r.value.known}):val("bool",{atom:r.value.atom,negated:!r.value.negated})};});
  if(node.kind==="binary"){
   const rows=[];for(const left of expr(node.left,state,"borrow",depth+1)){
    if(left.exit)fail("unsupported-return-in-condition");
    if(["&&","||"].includes(node.op)){
     requireType(left.value,"bool");const short=node.op==="||";
     const stopped=choose(left,short);if(stopped)rows.push({state:stopped,value:val("bool",{known:short})});
     const active=choose(left,!short);if(active)for(const right of expr(node.right,active,"move",depth+1)){requireType(right.value,"bool");rows.push(right);}
    }else for(const right of expr(node.right,left.state,"borrow",depth+1)){
     if(right.exit)fail("unsupported-return-in-comparison");let known;if(left.value.type!==right.value.type)fail("comparison-type-mismatch");
     if(INTEGERS.TYPES.includes(left.value.type)){
      if(typeof left.value.integer==="string"&&typeof right.value.integer==="string"){
       const l=BigInt(left.value.integer),r=BigInt(right.value.integer);known=node.op==="=="?l===r:node.op==="!="?l!==r:node.op==="<"?l<r:node.op==="<="?l<=r:node.op===">"?l>r:l>=r;
       rows.push({state:right.state,value:val("bool",{known})});
      }else rows.push({state:right.state,value:val("bool",{atom:++nextAtom})});
      continue;
     }
     if(!["==","!="].includes(node.op))fail("unsupported-comparison");
     if(left.value.type==="bool"){
      const l=boolValue(left.value,right.state),r=boolValue(right.value,right.state);if(l!==undefined&&r!==undefined)known=l===r;
      else if(left.value.atom===right.value.atom&&left.value.atom!==undefined)known=!!left.value.negated===!!right.value.negated;
      else if(typeof left.value.known==="boolean"||typeof right.value.known==="boolean"){
       const symbolic=typeof left.value.known==="boolean"?right.value:left.value,literal=typeof left.value.known==="boolean"?left.value.known:right.value.known;
       rows.push({state:right.state,value:val("bool",{atom:symbolic.atom,negated:!!symbolic.negated!==(!literal!==(node.op==="!="))})});continue;
      }else fail("unsupported-comparison-correlation");
     }else if(["str","String"].includes(left.value.type)&&typeof left.value.text==="string"&&typeof right.value.text==="string")known=left.value.text===right.value.text;
     else fail("unsupported-comparison");
     rows.push({state:right.state,value:val("bool",{known:node.op==="!="?!known:known})});
    }
   }return cap(rows);
  }
  if(node.kind==="if"){
   const rows=[];for(const condition of expr(node.condition,state,"move",depth+1)){if(condition.exit)fail("unsupported-return-in-condition");requireType(condition.value,"bool");for(const truth of [true,false]){const selected=choose(condition,truth);if(!selected)continue;const body=truth?node.then:node.otherwise;rows.push(...(body?block(body,selected,depth+1):[{state:selected,value:unit()}]));}}typeOf(rows);return cap(rows);
  }
  if(node.kind==="block")return block(node.block,state,depth+1);
  if(node.kind==="format"){
   if(!["{}","{:?}"].includes(node.format))fail("unsupported-format");const rows=[];
   for(const row of evaluateArgs([node.value],state,depth+1,"borrow")){
    const v=view(row.values[0]);if(!["str","String","OsString","env-vector-os","env-vector-text",...INTEGERS.TYPES].includes(v.type)||((v.type.startsWith("env-vector-")||v.type==="OsString")&&node.format!=="{:?}"))fail("unsupported-format-type");releaseFrame(row.state,row.frame);
    if(node.output){emit(v,node,"stdout");rows.push({state:row.state,value:unit()});}
    else rows.push({state:row.state,value:val("String",{origins:v.origins,...(typeof v.integer==="string"?{text:v.integer}:typeof v.text==="string"&&node.format==="{}"?{text:v.text}:{})})});
   }return rows;
  }
  if(node.kind==="stdcall"){
   const rows=[];for(const row of evaluateArgs(node.args,state,depth+1)){
    const args=row.values;let value;
    if(["std::env::vars_os","std::env::vars"].includes(node.path)){if(args.length)fail("invalid-arguments");value=val(node.path.endsWith("vars_os")?"env-iterator-os":"env-iterator-text",{origins:[{sourceKind:"stdlib-whole-environment"}]});}
    else if(["std::env::var_os","std::env::var"].includes(node.path)){if(args.length!==1)fail("invalid-arguments");pathLiteral(args[0]);if(args[0].text.includes("="))fail("invalid-environment-key");value=val(node.path.endsWith("var_os")?"env-option":"env-result-text",{atom:++nextAtom,origins:[{sourceKind:"stdlib-environment-value",environmentNameSha256:hash(args[0].text)}]});}
    else if(node.path==="std::fs::read_to_string"){if(args.length!==1)fail("invalid-arguments");value=val("file-result",{origins:[{sourceKind:"stdlib-file-text",pathnameSha256:pathLiteral(args[0])}]});}
    else if(node.path==="std::string::String::from"){if(args.length!==1||!["str","String"].includes(args[0].type))fail("invalid-string-conversion");value={...copy(args[0]),type:"String"};}
    else if(node.path==="std::ffi::OsString::from"){if(args.length!==1||!["str","String","OsString"].includes(args[0].type))fail("invalid-os-string-conversion");value={...copy(args[0]),type:"OsString"};}
    else if(node.path==="std::fs::write"){if(args.length!==2||!["str","String"].includes(view(args[1]).type))fail("invalid-write-arguments");emit(view(args[1]),node,"file-write-request",{destinationPathnameSha256:pathLiteral(args[0])});value=val("result-unit");}
    else if(node.path==="std::process::Command::new"){if(args.length!==1||!["str","String","OsString"].includes(view(args[0]).type))fail("invalid-command-arguments");const literal=args[0].type==="str";value=val("command",{programIdentityResolved:false,...(literal?{programSha256:pathLiteral(args[0])}:{}),arguments:[]});}
    else fail("unknown-stdlib-call");releaseFrame(row.state,row.frame);rows.push({state:row.state,value});
   }return cap(rows);
  }
  if(node.kind==="call"){
   const fn=ir.functions.get(node.name),rows=[];for(const row of evaluateArgs(node.args,state,depth+1)){
    if(row.values.length!==fn.parameters.length)fail("invalid-call-arguments");const values=row.values.map((v,i)=>parameter(v,fn.parameters[i].type));
    if(validation){releaseFrame(row.state,row.frame);rows.push({state:row.state,value:placeholder(fn.returns)});continue;}
    if(++calls>LIMITS.maxCallContexts)fail("call-context-budget");if(depth>=32)fail("call-depth-budget");
    const called=invoke(fn,row.state,values,depth+1);for(const r of called){releaseFrame(r.state,row.frame);rows.push(r);}
   }return cap(rows);
  }
  if(node.kind==="method")return method(node,state,depth);
  fail("unknown-expression");
 }
 function references(node,id){
  if(!node||typeof node!=="object")return false;
  if(node.binding?.id===id)return true;
  for(const [key,value]of Object.entries(node)){if(["binding","bindings","parameters"].includes(key))continue;if(Array.isArray(value)?value.some(v=>references(v,id)):value&&typeof value==="object"&&references(value,id))return true;}
  return false;
 }
 function receiverRoot(node){return node.kind==="var"?node.binding.id:node.kind==="method"?receiverRoot(node.receiver):undefined;}
 function method(node,state,depth){
  const mutate=["clear","push_str","arg","status","spawn","output"].includes(node.method),rows=[];
  for(const receiver of expr(node.receiver,state,mutate?"mutable":["is_some","is_none","is_ok","is_err"].includes(node.method)?"borrow":"move",depth+1)){
   if(receiver.exit)fail("unsupported-receiver-return");const v=receiver.value;
   const rootId=receiverRoot(node.receiver);if(mutate&&rootId!==undefined&&node.args.some(arg=>references(arg,rootId)))fail("overlapping-mutable-receiver");
   if(node.generic&&!(node.method==="collect"&&["env-iterator-os","env-iterator-text"].includes(v.type)))fail("unsupported-generics");
   for(const row of evaluateArgs(node.args,receiver.state,depth+1)){
    const args=row.values;let value;
    if(node.method==="collect"&&node.generic&&["env-iterator-os","env-iterator-text"].includes(v.type)&&!args.length)value=val(v.type.replace("iterator","vector"),{origins:v.origins});
    else if(["unwrap","expect"].includes(node.method)&&["file-result","result-unit","result-process-status","result-process-spawn","result-process-output"].includes(v.type)){
     if(args.length!==(node.method==="expect"?1:0)||(args.length&&args[0].type!=="str"))fail("invalid-result-arguments");value=v.type==="file-result"?val("String",{origins:v.origins}):v.type==="result-unit"?unit():val(v.type.replace("result-",""));
    }else if(["unwrap","expect"].includes(node.method)&&["env-option","env-result-text"].includes(v.type)){
     if(args.length!==(node.method==="expect"?1:0)||(args.length&&args[0].type!=="str"))fail(v.type==="env-option"?"invalid-option-arguments":"invalid-result-arguments");
     if(!validation){if(row.state.guards.get(v.atom)===false)continue;row.state.guards.set(v.atom,true);}
     value=val(v.type==="env-option"?"OsString":"String",{origins:v.origins});
    }else if(["is_some","is_none"].includes(node.method)&&v.type==="env-option"&&!args.length)value=val("bool",{atom:v.atom,negated:node.method==="is_none"});
    else if(["is_ok","is_err"].includes(node.method)&&v.type==="env-result-text"&&!args.length)value=val("bool",{atom:v.atom,negated:node.method==="is_err"});
    else if(["clear","push_str"].includes(node.method)&&v.type==="String"){
     const target=mutableTarget(node.receiver,row.state,"String");if(node.method==="clear"){if(args.length)fail("invalid-clear-arguments");target.value=val("String",{text:""});}
     else{if(args.length!==1||args[0].type!=="str")fail("invalid-append-arguments");target.value=copy(v);if(typeof v.text==="string")target.value.text=v.text+args[0].text;}
     value=unit();
    }else if(["arg","status","spawn","output"].includes(node.method)&&["command","command-ref"].includes(v.type)){
     let root=node.receiver.kind==="var"?node.receiver.binding.id:v.root;let command;
     if(root!==undefined){const target=row.state.vars.get(root);if(!target||!target.binding.mutable||target.moved||!target.initialized||target.value.type!=="command")fail("invalid-mutable-receiver");command=target.value;}
     else command=v;
     if(node.method==="arg"){if(args.length!==1||!["str","String","OsString"].includes(view(args[0]).type))fail("invalid-command-argument");command.arguments.push(...view(args[0]).origins);value={...copy(command),type:"command-ref",...(root!==undefined?{root}:{})};}
     else{if(args.length)fail("invalid-launch-arguments");emit({origins:command.arguments},node,"command-argument-launch-request",{programIdentityResolved:command.programIdentityResolved,...(command.programSha256?{programSha256:command.programSha256}:{}),launchKind:node.method});value=val("result-process-"+node.method);}
    }else fail("unknown-method");releaseFrame(row.state,row.frame);rows.push({state:row.state,value});
   }
  }return cap(rows);
 }
 function mutableTarget(node,state,type){if(node.kind!=="var")fail("unsupported-mutation-receiver");const target=state.vars.get(node.binding.id);if(!target||!target.binding.mutable||!target.initialized||target.moved||target.value.type!==type)fail("invalid-mutable-receiver");return target;}
 function placeholder(type){return val(type,type==="bool"?{atom:++nextAtom}:{});}
 function block(body,state,depth){
  let rows=[{state,value:unit()}];for(const statement of body.statements){tick();const active=rows.filter(r=>!r.exit),done=rows.filter(r=>r.exit);if(!active.length){if(!validation&&!rows.length)break;fail("unsupported-unreachable-statement");}const next=[...done];
   for(const row of active){
    if(statement.kind==="let"){
     const values=statement.init?expr(statement.init,row.state,"move",depth+1):[{state:row.state,value:null}];typeOf(values.filter(r=>r.value));
     for(const r of values){if(r.exit)fail("unsupported-return-in-binding");if(isReference(statement.binding.type)||r.value&&(["command-ref","macro-input"].includes(r.value.type)||isReference(r.value.type)))fail("unsupported-binding-type");if(r.value&&statement.binding.type)requireType(r.value,statement.binding.type);r.state.vars.set(statement.binding.id,{binding:statement.binding,initialized:!!r.value,moved:false,value:r.value||placeholder(statement.binding.type),type:statement.binding.type||r.value.type});next.push({state:r.state,value:unit()});}
    }else if(statement.kind==="assign"){
     for(const r of expr(statement.value,row.state,"move",depth+1)){if(r.exit)fail("unsupported-return-in-assignment");const binding=r.state.vars.get(statement.binding.id);if(!binding||(!binding.binding.mutable&&binding.initialized))fail("immutable-assignment");if(borrowed(r.state,statement.binding.id))fail("borrowed-owner-assignment");requireType(r.value,binding.type);if(["command-ref","macro-input"].includes(r.value.type)||isReference(r.value.type))fail("unsupported-assignment-type");binding.value=copy(r.value);binding.initialized=true;binding.moved=false;next.push({state:r.state,value:unit()});}
    }else if(statement.kind==="return"){
     for(const r of expr(statement.value,row.state,"return",depth+1)){requireType(r.value,currentFunction.returns);next.push({...r,exit:true});}
    }else{
     for(const r of expr(statement.value,row.state,"move",depth+1)){if(statement.implicit&&!r.exit)requireType(r.value,"unit");if(r.value?.type==="macro-input")fail("unsupported-macro-input-use");next.push(r.exit?r:{state:r.state,value:unit()});}
    }
   }rows=cap(next);
  }
  if(body.tail){const next=[];for(const row of rows){if(row.exit){next.push(row);continue;}next.push(...expr(body.tail,row.state,"return",depth+1));}rows=cap(next);}else rows=rows.map(r=>r.exit?r:{state:r.state,value:unit()});
  // Reference-valued blocks are outside this immediate-argument subset. In
  // particular, never return a view of an owner deleted at this block exit.
  for(const row of rows){if(isReference(row.value.type))fail("unsupported-reference-escape");for(const binding of body.bindings)row.state.vars.delete(binding.id);}return rows;
 }
 function invoke(fn,state,values,depth){
  const previous=currentFunction;currentFunction=fn;
  for(let i=0;i<fn.parameters.length;i++){const binding=fn.parameters[i];state.vars.set(binding.id,{binding,initialized:true,moved:false,value:copy(values[i]),type:binding.type});}
  const rows=block(fn.body,state,depth);for(const row of rows){requireType(row.value,fn.returns);for(const p of fn.parameters)row.state.vars.delete(p.id);delete row.exit;}
  currentFunction=previous;return rows;
 }
 for(const fn of ir.functions.values())invoke(fn,{vars:new Map(),guards:new Map()},fn.parameters.map(p=>placeholder(p.type)),0);
 validation=false;calls=0;
 const entry=ir.functions.get(ir.entrypoint);invoke(entry,{vars:new Map(),guards:new Map()},entry.parameters.map(p=>placeholder(p.type)),0);
 work.facts+=facts.length;
 return{matches:facts,entrypointRole:ir.macro?"cargo-proc-macro-function":undefined,steps,statementCount:ir.statementCount,functionCount:ir.functions.size};
}
module.exports={analyzeRustFlow,LIMITS};
