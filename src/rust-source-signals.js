"use strict";

// Source data only. This reader recognizes a typed whole-file Rust subset; it never
// invokes Rust, reads the environment, or evaluates a formatting macro.
const crypto=require("node:crypto");
const {isProxy}=require("node:util").types;
const LIMITS=Object.freeze({maxFiles:128,maxTotalBytes:4*1024*1024,maxFileBytes:128*1024,maxTokens:12000,maxCommentDepth:32,maxStatements:32,maxExpressionDepth:16});
const TYPED_SCOPE="rust-typed-immutable-stdlib-stdout-subset";
const SCOPE="rust-typed-cfg-stdlib-flow-subset";
const CFG=require("./rust-flow-analysis"),IR_LIMITS=require("./rust-flow-ir").LIMITS;
const REASON_FILES_LIMIT=5000;
// Fixed terminal refusal codes only: never copy source text or Error.message.
const REASON_CODES=Object.freeze([
  'aggregate-transfer-budget',
  'block-budget',
  'borrow-frame-budget',
  'borrow-owner-budget',
  'borrowed-owner-assignment',
  'borrowed-owner-use',
  'branch-type-mismatch',
  'call-context-budget',
  'call-depth-budget',
  'chained-comparison',
  'comment-budget',
  'comparison-type-mismatch',
  'documentation-comment',
  'unsupported-declarative-macro',
  'declarative-invocation-budget',
  'duplicate-function',
  'duplicate-parameter',
  'evaluation-depth-budget',
  'excluded-extension',
  'excluded-path',
  'expression-budget',
  'fact-budget',
  'file-byte-budget',
  'function-budget',
  'immutable-assignment',
  'import-budget',
  'integer-literal-budget',
  'integer-overflow',
  'unsupported-integer-literal',
  'unsupported-integer-negation',
  'unsupported-integer-type',
  'invalid-append-arguments',
  'invalid-arguments',
  'invalid-borrow-frame',
  'invalid-call-arguments',
  'invalid-clear-arguments',
  'invalid-command-argument',
  'invalid-command-arguments',
  'invalid-environment-key',
  'invalid-launch-arguments',
  'invalid-mutable-receiver',
  'invalid-os-string-conversion',
  'invalid-result-arguments',
  'invalid-string-conversion',
  'invalid-write-arguments',
  'ir-budget',
  'macro-input-shadow',
  'missing-statement-boundary',
  'overlapping-mutable-receiver',
  'path-budget',
  'recursive-call',
  'shadowed-binding',
  'shadowed-import',
  'signal-byte-budget',
  'signal-file-budget',
  'statement-budget',
  'token-budget',
  'transfer-budget',
  'truncated-source',
  'type-mismatch',
  'unavailable-binding',
  'unknown-expression',
  'unknown-local-call',
  'unknown-method',
  'unknown-stdlib-call',
  'unresolved-binding',
  'unresolved-import-path',
  'unsupported-assignment-type',
  'unsupported-attribute',
  'unsupported-attribute-position',
  'unsupported-binding',
  'unsupported-binding-type',
  'unsupported-block',
  'unsupported-call',
  'unsupported-character',
  'unsupported-comment',
  'unsupported-comparison',
  'unsupported-comparison-correlation',
  'unsupported-doc-attribute',
  'unsupported-doc-comment',
  'unsupported-entry-call',
  'unsupported-entrypoint',
  'unsupported-expression',
  'unsupported-extern',
  'unsupported-format',
  'unsupported-format-type',
  'unsupported-function-pointer',
  'unsupported-generics',
  'unsupported-helper-type',
  'unsupported-import',
  'unsupported-import-position',
  'unsupported-lint-attribute',
  'unsupported-literal-path',
  'unsupported-local-borrow',
  'unsupported-macro',
  'unsupported-macro-input-use',
  'unsupported-macro-signature',
  'unsupported-main',
  'unsupported-method',
  'unsupported-mutation-receiver',
  'unsupported-name',
  'unsupported-path',
  'unsupported-path-call',
  'unsupported-receiver-return',
  'unsupported-reference-escape',
  'unsupported-reference-type',
  'unsupported-return-in-argument',
  'unsupported-return-in-assignment',
  'unsupported-return-in-binding',
  'unsupported-return-in-comparison',
  'unsupported-return-in-condition',
  'unsupported-return-in-not',
  'unsupported-source',
  'unsupported-string',
  'unsupported-syntax',
  'unsupported-token',
  'unsupported-type',
  'unsupported-unreachable-statement',
  'untyped-binding',
]);
const REASON_SET=new Set(REASON_CODES);
const reasonCode=code=>REASON_SET.has(code)?code:"unsupported-syntax";
const LEGACY_SCOPE="rust-whole-environment-stdlib-debug-stdout-literal-subset";
function stop(code){const error=new Error(code);error.sourceCode=code;throw error;}
function exclusionReason(file,custom=false){
  if(typeof file!=="string"||file.length>4096||/(?:^|\/)(?:[._][^/]*|tests?|testdata|examples?|docs?|vendor|node_modules)(?:\/|$)/i.test(file))return"excluded-path";
  return !custom&&!file.endsWith(".rs")?"excluded-extension":null;
}
function excluded(file,custom=false){return exclusionReason(file,custom)!==null;}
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
    if(text.startsWith("::",at)||text.startsWith("->",at)){emit("punct",text.slice(at,at+2));at+=2;continue;}
    if("(){}<>_.,;=!#[]:".includes(c)){emit("punct",c);at++;continue;}
    stop("unsupported-syntax");
  }
  return tokens;
}
const RESERVED=new Set("as async await break const continue crate dyn else enum extern false fn for gen if impl in let loop match mod move mut pub ref return self Self static struct super trait true type unsafe use where while yield try abstract become box do final macro override priv typeof unsized virtual".split(" "));
function read(tokens,profile){
  let at=0,statements=0;
  const locals=new Map();
  const peek=()=>tokens[at],take=value=>{if(peek()?.value!==value||peek()?.kind==="string")stop("unsupported-syntax");return tokens[at++];};
  const sequence=values=>values.forEach(take);
  const statement=()=>{if(++statements>LIMITS.maxStatements)stop("statement-budget");};
  const identifier=()=>{
    const token=peek();if(token?.kind!=="id"||token.value==="_"||RESERVED.has(token.value))stop("unsupported-binding");
    at++;return token.value;
  };
  const literal=()=>{if(peek()?.kind!=="string")stop("unsupported-string");return tokens[at++].value;};
  function expression(mode="move",depth=0){
    if(depth>LIMITS.maxExpressionDepth)stop("expression-budget");
    let value;
    if(peek()?.kind==="string")value={type:"literal",text:literal()};
    else if(peek()?.value==="::"){
      sequence(["::","std","::"]);const module=identifier();take("::");const method=identifier();take("(");
      if(module==="env"&&method==="vars_os"){
        take(")");value={type:"environment-iterator"};
      }else if(module==="fs"&&method==="read_to_string"){
        const pathname=expression("move",depth+1);take(")");
        if(pathname.type!=="literal"||!pathname.text||pathname.text.length>4096||/[\x00-\x1f\x7f]/.test(pathname.text))stop("unsupported-path");
        value={type:"file-result",pathnameSha256:crypto.createHash("sha256").update(pathname.text).digest("hex")};
      }else stop("unsupported-call");
    }else{
      const name=identifier(),binding=locals.get(name);
      if(!binding||binding.moved)stop("unavailable-binding");
      if(binding.value.type==="macro-input")stop("unsupported-macro-input-use");
      // The supported methods consume their receiver. Formatting the final
      // value borrows it; literal &str bindings are Copy, owned values are not.
      if(binding.value.type!=="literal"&&(mode==="move"||peek()?.value==="."))binding.moved=true;
      value=binding.value;
    }
    while(peek()?.value==="."){
      take(".");const method=identifier();
      if(method==="collect"&&value.type==="environment-iterator"){
        sequence(["::","<","::","std","::","vec","::","Vec","<","_",">",">","(",")"]);
        value={type:"environment-vector"};
      }else if(["unwrap","expect"].includes(method)&&value.type==="file-result"){
        take("(");if(method==="expect")literal();take(")");
        value={type:"file-string",pathnameSha256:value.pathnameSha256};
      }else stop("unsupported-method");
    }
    return value;
  }
  let entrypointRole,input;
  const macro=profile?.role==="cargo-proc-macro-function"&&peek()?.value==="extern";
  if(macro){
    sequence(["extern","crate","proc_macro",";"]);
    sequence(["#","[","proc_macro","]","pub","fn"]);const name=identifier();
    if(["std","proc_macro"].includes(name))stop("unsupported-macro-signature");
    take("(");input=identifier();if(["std","proc_macro",name].includes(input))stop("unsupported-macro-signature");
    sequence([":","::","proc_macro","::","TokenStream",")","->","::","proc_macro","::","TokenStream","{"]);
    locals.set(input,{value:{type:"macro-input"},moved:false});entrypointRole="cargo-proc-macro-function";
  }else{sequence(["fn","main","(",")","{"]);if(profile?.role==="cargo-build-main")entrypointRole="cargo-build-main";}
  while(peek()?.value==="let"){
    statement();take("let");const name=identifier();
    if(locals.has(name))stop("shadowed-binding");
    take("=");const value=expression();take(";");locals.set(name,{value,moved:false});
  }
  statement();const start=peek();sequence(["::","std","::","println","!","("]);
  const format=literal();if(!["{}","{:?}"].includes(format))stop("unsupported-format");take(",");
  const output=expression("borrow");sequence([")",";"]);
  if(macro){take(input);if(locals.get(input)?.moved)stop("unavailable-binding");}take("}");
  if(at!==tokens.length)stop("unsupported-syntax");
  if(!["literal","file-string","environment-vector"].includes(output.type)||(format==="{}"&&output.type==="environment-vector"))stop("unsupported-format-type");
  if(output.type==="literal")return {matches:[],entrypointRole};
  const match={line:start.line,index:start.index};
  if(output.type==="file-string")Object.assign(match,{sourceKind:"stdlib-file-text",pathnameSha256:output.pathnameSha256});
  if(entrypointRole)Object.assign(match,{declaredSourceRole:entrypointRole,sourceSHA256:profile.sourceSHA256,manifestSHA256:profile.manifestSHA256});
  return {matches:[match],entrypointRole};
}
function inspectRustSource(file,content,profile,work,legacyOnly=false){
  const candidate=profile&&["cargo-build-main","cargo-proc-macro-function"].includes(profile.role);
  if(excluded(file,candidate))return{status:"excluded",reason:exclusionReason(file,candidate),matches:[]};
  if(typeof content!=="string")return{status:"abstained",reason:"unsupported-source",matches:[]};
  if(content.length>LIMITS.maxFileBytes||Buffer.byteLength(content)>LIMITS.maxFileBytes)return{status:"budget",reason:"file-byte-budget",matches:[]};
  const verified=candidate&&/^[a-f0-9]{64}$/.test(profile.manifestSHA256||"")&&crypto.createHash("sha256").update(content).digest("hex")===profile.sourceSHA256;
  if(!verified&&!file.endsWith(".rs"))return{status:"excluded",reason:"excluded-extension",matches:[]};
  try{const {matches,entrypointRole}=read(lex(content),verified?profile:null);return{status:matches.length?"matched":"analyzed",matches,...(entrypointRole?{entrypointRole}:{})};}
  catch(error){
    if(!error.sourceCode)throw error;
    if(legacyOnly)return{status:error.sourceCode.endsWith("budget")?"budget":"abstained",reason:error.sourceCode,matches:[]};
    if(error.sourceCode.endsWith("budget")&&error.sourceCode!=="statement-budget")return{status:"budget",reason:error.sourceCode,matches:[]};
    try{
      if(work&&work.steps>=CFG.LIMITS.maxTotalSteps)require("./rust-flow-ir").fail("aggregate-transfer-budget");
      const result=CFG.analyzeRustFlow(content,{allowProcMacro:verified&&profile.role==="cargo-proc-macro-function",...(work?{work}:{})});
      const entrypointRole=result.entrypointRole||(verified&&profile.role==="cargo-build-main"?"cargo-build-main":undefined);
      const matches=result.matches.map(match=>({...match,...(entrypointRole?{declaredSourceRole:entrypointRole,sourceSHA256:profile.sourceSHA256,manifestSHA256:profile.manifestSHA256}:{})}));
      const status=matches.length?"matched":"analyzed";
      return{status,matches,controlFlowStatus:status,...(entrypointRole?{entrypointRole}:{})};
    }catch(next){if(!next.rustFlowCode)throw next;const status=next.rustFlowCode.endsWith("budget")?"budget":"abstained";return{status,matches:[],reason:next.rustFlowCode,controlFlowStatus:status};}
  }
}
function inspectRustSources(sourceFiles,truncatedSourcePaths=new Set(),profiles=new Map()){
  const matches=[],counts={matched:0,analyzed:0,abstained:0,excluded:0,budget:0},cfgCounts={matched:0,analyzed:0,abstained:0,budget:0},work={steps:0,facts:0},selected=[];let files=0,bytes=0,truncatedFilesExcluded=0,reasonFiles=0,reasonCountsTruncated=false;
  const reasonCounts={};
  const note=code=>{if(reasonFiles>=REASON_FILES_LIMIT){reasonCountsTruncated=true;return;}const key=reasonCode(code);reasonCounts[key]=(reasonCounts[key]||0)+1;reasonFiles++;};
  // Source map enumeration is bounded by the existing collector. These ceilings
  // bound selected signal reads, independently of collection coverage.
  for(const[file,content]of Object.entries(sourceFiles).sort(([a],[b])=>a.localeCompare(b))){
    const profile=profiles instanceof Map?profiles.get(file):null;
    const flow=status=>{if(profile?.reference?.status==="collected")profile.reference.flowStatus=status;};
    if(excluded(file,profile&&["cargo-build-main","cargo-proc-macro-function"].includes(profile.role))){counts.excluded++;note(exclusionReason(file,profile&&["cargo-build-main","cargo-proc-macro-function"].includes(profile.role)));flow("excluded");continue;}
    if(truncatedSourcePaths.has(file)){counts.budget++;truncatedFilesExcluded++;note("truncated-source");flow("budget");continue;}
    if(typeof content!=="string"){counts.abstained++;note("unsupported-source");flow("abstained");continue;}
    if(content.length>LIMITS.maxFileBytes){counts.budget++;note("file-byte-budget");flow("budget");continue;}
    const size=Buffer.byteLength(content);
    if(size>LIMITS.maxFileBytes||files>=LIMITS.maxFiles||bytes+size>LIMITS.maxTotalBytes){counts.budget++;note(size>LIMITS.maxFileBytes?"file-byte-budget":files>=LIMITS.maxFiles?"signal-file-budget":"signal-byte-budget");flow("budget");continue;}
    files++;bytes+=size;
    const legacy=inspectRustSource(file,content,profile,undefined,true);
    if(["matched","analyzed"].includes(legacy.status))work.facts+=legacy.matches.length;
    selected.push({file,content,profile,legacy,flow});
  }
  // Reserve all legacy facts first: the new engine cannot crowd out a previous
  // supported result merely by producing many earlier CFG facts.
  for(const {file,content,profile,legacy,flow} of selected){
    const result=["matched","analyzed"].includes(legacy.status)?legacy:inspectRustSource(file,content,profile,work);
    counts[result.status]++;if(!["matched","analyzed"].includes(result.status))note(result.reason);if(result.controlFlowStatus)cfgCounts[result.controlFlowStatus]++;
    flow(["matched","analyzed"].includes(result.status)?result.entrypointRole?(result.status==="matched"?"linked":"no-link"):"unmodeled-entrypoint":result.status);
    for(const match of result.matches)matches.push({...match,file});
  }
  // Supported means accepted by a bounded source subset, not compiled or run.
  // sourceFacts counts emitted matches, not risk findings or installation grants.
  return{matches,coverage:{complete:false,scope:SCOPE,filesReadForSignals:files,bytesReadForSignals:bytes,truncatedFilesExcluded,filesSupportedSemantically:counts.matched+counts.analyzed,sourceFacts:matches.length,reasonCounts,reasonCountsTruncated,diagnosticLimits:{maxReasonFiles:REASON_FILES_LIMIT},statusCounts:counts,controlFlow:{scope:SCOPE,statusCounts:cfgCounts,transferSteps:work.steps,limits:{...IR_LIMITS,...CFG.LIMITS}},limits:LIMITS,nativeBehaviorModeled:false,graphResolved:false}};
}
function ownData(value,key){return value&&typeof value==="object"&&!isProxy(value)?Object.getOwnPropertyDescriptor(value,key)?.value:undefined;}
function publicReasons(value){
  const input=ownData(value,"reasonCounts"),flag=ownData(value,"reasonCountsTruncated");
  if(!input||typeof input!=="object"||isProxy(input)||Array.isArray(input))return{reasonCounts:null,reasonCountsTruncated:input===undefined&&flag===undefined?null:true};
  const counts={};let total=0,invalid=false;
  for(const code of REASON_CODES){
    const descriptor=Object.getOwnPropertyDescriptor(input,code);if(!descriptor)continue;const n=descriptor.value;
    if(!Object.hasOwn(descriptor,"value")||!Number.isSafeInteger(n)||n<1||n>REASON_FILES_LIMIT){invalid=true;continue;}
    total+=n;if(total>REASON_FILES_LIMIT)return{reasonCounts:null,reasonCountsTruncated:true};counts[code]=n;
  }
  return{reasonCounts:counts,reasonCountsTruncated:invalid||flag===true?true:flag===false?false:null};
}
function publicRustSourceCoverage(value){
  if(!value||typeof value!=="object"||isProxy(value)||Array.isArray(value))return undefined;
  const count=(n,max=Number.MAX_SAFE_INTEGER)=>Number.isSafeInteger(n)&&n>=0&&n<=max?n:null;
  return{complete:false,scope:[LEGACY_SCOPE,TYPED_SCOPE,SCOPE].includes(value.scope)?value.scope:SCOPE,filesReadForSignals:count(value.filesReadForSignals,LIMITS.maxFiles),bytesReadForSignals:count(value.bytesReadForSignals,LIMITS.maxTotalBytes),truncatedFilesExcluded:count(value.truncatedFilesExcluded,REASON_FILES_LIMIT),filesSupportedSemantically:count(ownData(value,"filesSupportedSemantically"),LIMITS.maxFiles),sourceFacts:count(ownData(value,"sourceFacts"),CFG.LIMITS.maxFacts),...publicReasons(value),diagnosticLimits:{maxReasonFiles:REASON_FILES_LIMIT},statusCounts:Object.fromEntries(["matched","analyzed","abstained","excluded","budget"].map(k=>[k,count(value.statusCounts?.[k],["matched","analyzed"].includes(k)?LIMITS.maxFiles:REASON_FILES_LIMIT)])),controlFlow:{scope:SCOPE,statusCounts:Object.fromEntries(["matched","analyzed","abstained","budget"].map(k=>[k,count(value.controlFlow?.statusCounts?.[k],LIMITS.maxFiles)])),transferSteps:count(value.controlFlow?.transferSteps,CFG.LIMITS.maxTotalSteps+1),limits:{...IR_LIMITS,...CFG.LIMITS}},limits:{...LIMITS},nativeBehaviorModeled:false,graphResolved:false};
}
module.exports={inspectRustSource,inspectRustSources,publicRustSourceCoverage,LIMITS};
