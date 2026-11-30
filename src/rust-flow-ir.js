"use strict";
// Private Rust subset IR. Source remains data; no compiler or macro expansion.
const LIMITS=Object.freeze({maxTokens:12000,maxFunctions:8,maxStatements:128,maxBlockDepth:8,maxExpressionDepth:16,maxCommentDepth:32,maxIRNodes:4096,maxIRDepth:48});
function fail(code){const error=new Error(code);error.rustFlowCode=code;throw error;}
const RESERVED=new Set("as async await break const continue crate dyn else enum extern false fn for gen if impl in let loop match mod move mut pub ref return self Self static struct super trait true type unsafe use where while yield try abstract become box do final macro override priv typeof unsized virtual".split(" "));
function tokenize(text){
 if(typeof text!=="string"||/[\0\ufeff]/.test(text))fail("unsupported-source");
 const out=[];let at=0,line=1;
 const emit=(kind,value,index=at,startLine=line)=>{if(out.length>=LIMITS.maxTokens)fail("token-budget");out.push({kind,value,index,line:startLine});};
 while(at<text.length){const c=text[at];
  if(/[ \t\r\n]/.test(c)){if(c==="\n")line++;at++;continue;}
  if(text.startsWith("//",at)){if(["/","!"].includes(text[at+2]))fail("documentation-comment");at+=2;while(at<text.length&&text[at]!=="\n")at++;continue;}
  if(text.startsWith("/*",at)){if(["*","!"].includes(text[at+2]))fail("documentation-comment");at+=2;let depth=1;while(at<text.length&&depth){if(text.startsWith("/*",at)){if(++depth>LIMITS.maxCommentDepth)fail("comment-budget");at+=2;}else if(text.startsWith("*/",at)){depth--;at+=2;}else{if(text[at]==="\n")line++;at++;}}if(depth)fail("unsupported-comment");continue;}
  if(c==='"'){const start=at++,startLine=line;let value="",closed=false;while(at<text.length){const ch=text[at++];if(ch==='"'){closed=true;break;}if(ch==="\\"){const escape=text[at++],map={'"':'"',"\\":"\\",n:"\n",r:"\r",t:"\t"};if(!Object.hasOwn(map,escape))fail("unsupported-string");value+=map[escape];}else{if(ch.charCodeAt(0)<32||ch.charCodeAt(0)>126)fail("unsupported-string");value+=ch;}}if(!closed)fail("unsupported-string");emit("string",value,start,startLine);continue;}
  if(/[A-Za-z_]/.test(c)){const start=at++;while(/[A-Za-z0-9_]/.test(text[at]||"!"))at++;emit("id",text.slice(start,at),start);continue;}
  const two=text.slice(at,at+2);if(["::","->","==","!=","&&","||"].includes(two)){emit("punct",two);at+=2;continue;}
  if("(){}<>_.,;=!#[]:".includes(c)){emit("punct",c);at++;continue;}
  fail("unsupported-token");
 }
 return out;
}
function parseRustUnit(text,{allowProcMacro=false}={}){
 const tokens=tokenize(text),functions=new Map();let at=0,nextBinding=0,statements=0,externProc=false,currentMacroInput,blockDepth=0;
 const scopes=[],scopeBindings=[];
 const peek=()=>tokens[at],take=value=>{if(symbol()!==value||peek()?.kind==="string")fail("unsupported-syntax");return tokens[at++];};
 const symbol=()=>peek()?.kind==="string"?undefined:peek()?.value;
 const seq=values=>values.forEach(take);
 const name=()=>{const t=peek();if(t?.kind!=="id"||t.value==="_"||RESERVED.has(t.value))fail("unsupported-name");at++;return t.value;};
 const location=t=>({index:t.index,line:t.line});
 const statement=()=>{if(++statements>LIMITS.maxStatements)fail("statement-budget");};
 const lookup=n=>{for(let k=scopes.length-1;k>=0;k--)if(scopes[k].has(n))return scopes[k].get(n);return null;};
 const declare=(n,type,mutable=false)=>{if(currentMacroInput===n)fail("macro-input-shadow");const binding={id:++nextBinding,name:n,type,mutable};scopes.at(-1).set(n,binding);scopeBindings.at(-1).push(binding);return binding;};
 function type(){if(symbol()==="bool"&&peek()?.kind==="id"){at++;return "bool";}if(symbol()==="("){seq(["(",")"]);return "unit";}seq(["::"]);const first=name();take("::");const second=name();if(first==="proc_macro"&&second==="TokenStream")return "macro-input";if(first==="std"&&second==="string"){seq(["::","String"]);return "String";}fail("unsupported-type");}
 function args(depth){take("(");const values=[];if(symbol()!==")")while(true){values.push(expression(depth+1));if(symbol()!==",")break;at++;if(symbol()===")")break;}take(")");return values;}
 function prefix(depth){
  if(depth>LIMITS.maxExpressionDepth)fail("expression-budget");const t=peek();if(!t)fail("unsupported-expression");
  if(t.kind==="string"){at++;return{kind:"literal",type:"str",value:t.value,...location(t)};}
  if(["true","false"].includes(t.value)){at++;return{kind:"literal",type:"bool",value:t.value==="true",...location(t)};}
  if(t.value==="!"){at++;return{kind:"not",value:prefix(depth+1),...location(t)};}
  if(t.value==="("){at++;if(symbol()===")"){at++;return{kind:"literal",type:"unit",value:null,...location(t)};}const value=expression(depth+1);take(")");value.parenthesized=true;return value;}
  if(t.value==="if"){at++;const condition=expression(depth+1),then=block(depth+1);let otherwise=null;if(symbol()==="else"){at++;otherwise=symbol()==="if"?{statements:[],tail:prefix(depth+1),bindings:[]}:block(depth+1);}return{kind:"if",condition,then,otherwise,...location(t)};}
  if(t.value==="{")return{kind:"block",block:block(depth+1),...location(t)};
  if(t.value==="::"){
   at++;const path=[name()];while(symbol()==="::"){at++;path.push(name());}
   if(path[0]!=="std")fail("unsupported-path-call");
   if(symbol()==="!"){at++;if(path.length!==2||!["println","format"].includes(path[1]))fail("unsupported-macro");take("(");if(peek()?.kind!=="string")fail("unsupported-format");const format=tokens[at++].value;take(",");const value=expression(depth+1);if(symbol()===",")at++;take(")");return{kind:"format",output:path[1]==="println",format,value,...location(t)};}
   return{kind:"stdcall",path:path.join("::"),args:args(depth),...location(t)};
  }
  const n=name(),binding=lookup(n);
  if(symbol()==="("){if(binding)fail("unsupported-function-pointer");return{kind:"call",name:n,args:args(depth),...location(t)};}
  if(!binding)fail("unresolved-binding");return{kind:"var",binding,...location(t)};
 }
 function postfix(depth){let value=prefix(depth);while(symbol()==="."){take(".");const t=peek(),method=name();let generic=false;if(symbol()==="::"){seq(["::","<","::","std","::","vec","::","Vec","<","_",">",">"]);generic=true;}value={kind:"method",receiver:value,method,generic,args:args(depth),...location(t)};}return value;}
 function expression(depth=0,min=0){let left=postfix(depth);const precedence={"||":1,"&&":2,"==":3,"!=":3};while(precedence[symbol()]>min){const t=tokens[at++];if(["==","!="].includes(t.value)&&left.kind==="binary"&&["==","!="].includes(left.op)&&!left.parenthesized)fail("chained-comparison");const right=expression(depth+1,precedence[t.value]);left={kind:"binary",op:t.value,left,right,...location(t)};}return left;}
 function block(depth=0){
  if(++blockDepth>LIMITS.maxBlockDepth)fail("block-budget");take("{");scopes.push(new Map());scopeBindings.push([]);const items=[];let tail=null;
  while(symbol()!=="}"){
   if(!peek())fail("unsupported-block");statement();const t=peek();
   if(t.kind==="id"&&t.value==="let"){at++;let mutable=false;if(symbol()==="mut"){at++;mutable=true;}const n=name();let annotated=null,init=null;if(symbol()===":"){at++;annotated=type();}if(symbol()==="="){at++;init=expression();}if(!annotated&&!init)fail("untyped-binding");take(";");items.push({kind:"let",binding:declare(n,annotated,mutable),init,...location(t)});continue;}
   if(t.kind==="id"&&t.value==="return"){at++;const value=symbol()===";"?{kind:"literal",type:"unit",value:null,...location(t)}:expression();take(";");items.push({kind:"return",value,...location(t)});continue;}
   if(t.kind==="id"&&tokens[at+1]?.kind==="punct"&&tokens[at+1]?.value==="="){const n=name(),binding=lookup(n);if(!binding)fail("unresolved-binding");take("=");const value=expression();take(";");items.push({kind:"assign",binding,value,...location(t)});continue;}
   const value=expression();if(symbol()===";"){at++;items.push({kind:"expr",value,...location(t)});}else if(symbol()==="}"){tail=value;break;}else if(["if","block"].includes(value.kind))items.push({kind:"expr",value,implicit:true,...location(t)});else fail("missing-statement-boundary");
  }
  take("}");scopes.pop();const bindings=scopeBindings.pop();blockDepth--;return{statements:items,tail,bindings};
 }
 if(symbol()==="extern"){if(!allowProcMacro)fail("unsupported-extern");seq(["extern","crate","proc_macro",";"]);externProc=true;}
 while(at<tokens.length){
  if(functions.size>=LIMITS.maxFunctions)fail("function-budget");let macro=false;
  if(symbol()==="#"){if(!allowProcMacro||!externProc)fail("unsupported-attribute");seq(["#","[","proc_macro","]","pub"]);macro=true;}
  seq(["fn"]);const n=name();if(functions.has(n)||["std","proc_macro"].includes(n))fail("duplicate-function");
  take("(");scopes.push(new Map());scopeBindings.push([]);const parameters=[];currentMacroInput=null;
  if(symbol()!==")")while(true){const p=name();if(scopes.at(-1).has(p))fail("duplicate-parameter");take(":");const annotated=type();parameters.push(declare(p,annotated));if(symbol()!==",")break;at++;if(symbol()===")")break;}
  take(")");let returns="unit";if(symbol()==="->"){at++;returns=type();}
  if(macro){if(parameters.length!==1||["std","proc_macro",n].includes(parameters[0]?.name)||parameters[0].type!=="macro-input"||returns!=="macro-input")fail("unsupported-macro-signature");currentMacroInput=parameters[0].name;}
  else if(parameters.some(p=>!["String","bool","unit"].includes(p.type))||!["String","bool","unit"].includes(returns))fail("unsupported-helper-type");
  if(n==="main"&&(parameters.length||returns!=="unit"||macro))fail("unsupported-main");
  const body=block();currentMacroInput=null;scopes.pop();scopeBindings.pop();functions.set(n,{name:n,parameters,returns,body,macro});
 }
 // Iterative preflight before any recursive visitor: loop-built postfix and
 // left-associative trees must obey structural bounds as well as parser depth.
 const pending=[...functions.values()].map(fn=>({node:fn.body,depth:0}));let nodes=0;
 while(pending.length){const {node,depth}=pending.pop();if(++nodes>LIMITS.maxIRNodes||depth>LIMITS.maxIRDepth)fail("ir-budget");for(const [key,value] of Object.entries(node)){if(["binding","bindings","parameters"].includes(key))continue;if(Array.isArray(value)){for(const child of value)if(child&&typeof child==="object")pending.push({node:child,depth:depth+1});}else if(value&&typeof value==="object")pending.push({node:value,depth:depth+1});}}
 const macros=[...functions.values()].filter(fn=>fn.macro);
 if(macros.length>1||(!macros.length&&!functions.has("main")))fail("unsupported-entrypoint");
 return{functions,entrypoint:macros.length?macros[0].name:"main",macro:macros.length===1,statementCount:statements,tokenCount:tokens.length};
}
module.exports={parseRustUnit,LIMITS,fail};
