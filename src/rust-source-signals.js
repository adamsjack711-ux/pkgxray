"use strict";

// Source data only. This reader recognizes one whole-file Rust subset; it never
// invokes Rust, reads the environment, or evaluates a formatting macro.
const LIMITS=Object.freeze({maxFiles:128,maxTotalBytes:4*1024*1024,maxFileBytes:128*1024,maxTokens:12000,maxCommentDepth:32});
const SCOPE="rust-whole-environment-stdlib-debug-stdout-literal-subset";
function stop(code){const error=new Error(code);error.sourceCode=code;throw error;}
function excluded(file){return typeof file!=="string"||file.length>4096||!file.endsWith(".rs")||/(?:^|\/)(?:[._][^/]*|tests?|testdata|examples?|docs?|vendor|node_modules)(?:\/|$)/i.test(file);}
function lex(text){
  if(/[\0\ufeff]/.test(text))stop("unsupported-character");
  const tokens=[];let at=0,line=1;
  const emit=(kind,value,index=at,startLine=line)=>{if(tokens.length>=LIMITS.maxTokens)stop("token-budget");tokens.push({kind,value,index,line:startLine});};
  while(at<text.length){
    const c=text[at];
    if(/[ \t\r\n]/.test(c)){if(c==="\n")line++;at++;continue;}
    if(text.startsWith("//",at)){
      if(text[at+2]==="/"||text[at+2]==="!")stop("documentation-comment");
      at+=2;while(at<text.length&&text[at]!=="\n")at++;continue;
    }
    if(text.startsWith("/*",at)){
      if(text[at+2]==="*"||text[at+2]==="!")stop("documentation-comment");
      at+=2;let depth=1;
      while(at<text.length&&depth){
        if(text.startsWith("/*",at)){if(++depth>LIMITS.maxCommentDepth)stop("comment-budget");at+=2;}
        else if(text.startsWith("*/",at)){depth--;at+=2;}
        else{if(text[at]==="\n")line++;at++;}
      }
      if(depth)stop("unsupported-syntax");continue;
    }
    if(c==='"'){
      const start=at++,startLine=line;let value="",closed=false;
      while(at<text.length){
        const ch=text[at++];if(ch==='"'){closed=true;break;}
        if(ch==="\\"){
          const escape=text[at++],map={'"':'"',"\\":"\\",n:"\n",r:"\r",t:"\t"};
          if(!Object.hasOwn(map,escape))stop("unsupported-string");value+=map[escape];
        }else{if(ch.charCodeAt(0)<32||ch.charCodeAt(0)>126)stop("unsupported-string");value+=ch;}
      }
      if(!closed)stop("unsupported-string");emit("string",value,start,startLine);continue;
    }
    if(/[A-Za-z_]/.test(c)){const start=at++;while(/[A-Za-z0-9_]/.test(text[at]||"!"))at++;emit("id",text.slice(start,at),start);continue;}
    if(text.startsWith("::",at)){emit("punct","::");at+=2;continue;}
    if("(){}<>_.,;=!".includes(c)){emit("punct",c);at++;continue;}
    stop("unsupported-syntax");
  }
  return tokens;
}
const RESERVED=new Set("as async await break const continue crate dyn else enum extern false fn for gen if impl in let loop match mod move mut pub ref return self Self static struct super trait true type unsafe use where while yield try abstract become box do final macro override priv typeof unsized virtual".split(" "));
function read(tokens){
  let at=0,binding=null;
  const peek=()=>tokens[at],take=value=>{if(peek()?.value!==value||peek()?.kind==="string")stop("unsupported-syntax");return tokens[at++];};
  const sequence=values=>values.forEach(take);
  const environment=()=>sequence(["::","std","::","env","::", "vars_os","(",")",".","collect","::","<","::","std","::","vec","::","Vec","<","_",">",">","(",")"]);
  sequence(["fn","main","(",")","{"]);
  if(peek()?.value==="let"){
    at++;const name=peek();
    if(name?.kind!=="id"||name.value==="_"||RESERVED.has(name.value))stop("unsupported-binding");
    binding=name.value;at++;take("=");environment();take(";");
  }
  const start=peek();sequence(["::","std","::","println","!","("]);
  if(peek()?.kind!=="string"||peek().value!=="{:?}")stop("unsupported-format");at++;take(",");
  if(binding){if(peek()?.kind!=="id"||peek().value!==binding)stop("unsupported-binding");at++;}else environment();
  sequence([")",";","}"]);
  if(at!==tokens.length)stop("unsupported-syntax");
  return {line:start.line,index:start.index};
}
function inspectRustSource(file,content){
  if(excluded(file))return{status:"excluded",matches:[]};
  if(typeof content!=="string")return{status:"abstained",reason:"unsupported-source",matches:[]};
  if(content.length>LIMITS.maxFileBytes||Buffer.byteLength(content)>LIMITS.maxFileBytes)return{status:"budget",matches:[]};
  try{return{status:"matched",matches:[read(lex(content))]};}
  catch(error){if(!error.sourceCode)throw error;return{status:error.sourceCode.endsWith("budget")?"budget":"abstained",reason:error.sourceCode,matches:[]};}
}
function inspectRustSources(sourceFiles,truncatedSourcePaths=new Set()){
  const matches=[],counts={matched:0,abstained:0,excluded:0,budget:0};let files=0,bytes=0,truncatedFilesExcluded=0;
  // Source map enumeration is bounded by the existing collector. These ceilings
  // bound selected signal reads, independently of collection coverage.
  for(const[file,content]of Object.entries(sourceFiles).sort(([a],[b])=>a.localeCompare(b))){
    if(excluded(file)){counts.excluded++;continue;}
    if(truncatedSourcePaths.has(file)){counts.budget++;truncatedFilesExcluded++;continue;}
    if(typeof content!=="string"){counts.abstained++;continue;}
    if(content.length>LIMITS.maxFileBytes){counts.budget++;continue;}
    const size=Buffer.byteLength(content);
    if(size>LIMITS.maxFileBytes||files>=LIMITS.maxFiles||bytes+size>LIMITS.maxTotalBytes){counts.budget++;continue;}
    files++;bytes+=size;const result=inspectRustSource(file,content);counts[result.status]++;
    for(const match of result.matches)matches.push({...match,file});
  }
  return{matches,coverage:{complete:false,scope:SCOPE,filesReadForSignals:files,bytesReadForSignals:bytes,truncatedFilesExcluded,statusCounts:counts,limits:LIMITS,nativeBehaviorModeled:false,graphResolved:false}};
}
function publicRustSourceCoverage(value){
  if(!value||typeof value!=="object"||Array.isArray(value))return undefined;
  const count=(n,max=Number.MAX_SAFE_INTEGER)=>Number.isSafeInteger(n)&&n>=0&&n<=max?n:null;
  return{complete:false,scope:SCOPE,filesReadForSignals:count(value.filesReadForSignals,LIMITS.maxFiles),bytesReadForSignals:count(value.bytesReadForSignals,LIMITS.maxTotalBytes),truncatedFilesExcluded:count(value.truncatedFilesExcluded),statusCounts:Object.fromEntries(["matched","abstained","excluded","budget"].map(k=>[k,count(value.statusCounts?.[k],k==="matched"?LIMITS.maxFiles:Number.MAX_SAFE_INTEGER)])),limits:{...LIMITS},nativeBehaviorModeled:false,graphResolved:false};
}
module.exports={inspectRustSource,inspectRustSources,publicRustSourceCoverage,LIMITS};
