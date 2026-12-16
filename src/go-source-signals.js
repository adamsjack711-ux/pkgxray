"use strict";

// A deliberately small Go source-link reader. No Go toolchain, target code,
// environment access, HTTP client or cross-file evaluation is invoked.
const path = require("node:path").posix;
const LIMITS = Object.freeze({ maxFiles:128, maxTotalBytes:4*1024*1024, maxFileBytes:256*1024,
  maxTokens:20000, maxDepth:32, maxStatements:128 });
const KEYWORDS=new Set("break default func interface select case defer go map struct chan else goto package switch const fallthrough if range type continue for import return var".split(" "));
const PACKAGES=new Map([["os","os"],["strings","strings"],["net/http","http"]]);
const ENVIRONMENT=Symbol("whole environment list"),JOINED=Symbol("joined whole environment"),READER=Symbol("whole environment reader");
function fail(code){const error=new Error(code);error.signalCode=code;throw error;}
function excludedPath(file) {
  if(typeof file!=="string"||file.length>4096||!file.endsWith(".go"))return true;
  const base=path.basename(file);
  // Filename-selected build constraints are not interpreted. The conservative
  // first slice excludes underscore spellings altogether, including _test.go.
  return /^[._]/.test(base)||base.includes("_")||/(?:^|\/)(?:tests?|testdata|examples?|docs?|vendor|node_modules|\.git)(?:\/|$)/i.test(file);
}
function lex(content) {
  if(content.includes("\0")||content.includes("\ufeff"))fail("unsupported-source-character");
  const tokens=[];let at=0,line=1,canEnd=false;
  const emit=(kind,text,value,start=at,startLine=line)=>{
    if(tokens.length>=LIMITS.maxTokens)fail("token-budget");
    tokens.push({kind,text,value,start,line:startLine});
    canEnd=kind==="string"||(kind==="id"&&(!KEYWORDS.has(text)||["break","continue","fallthrough","return"].includes(text)))||["}",")", "]"].includes(text);
  };
  const newline=()=>{if(canEnd)emit("punct",";");line++;canEnd=false;};
  while(at<content.length) {
    const char=content[at];
    if(char===" "||char==="\t"||char==="\r"){at++;continue;}
    if(char==="\n"){newline();at++;continue;}
    if(content.slice(at,at+2)==="//") {
      const start=at;at+=2;while(at<content.length&&content[at]!=="\n")at++;
      if(/^\s*(?:go:|line\s|\+build\b)/.test(content.slice(start+2,at)))fail("compiler-directive");
      continue;
    }
    if(content.slice(at,at+2)==="/*") {
      if(/^\/\*line\s/.test(content.slice(at,at+16)))fail("compiler-directive");
      at+=2;let closed=false;
      while(at<content.length){if(content.slice(at,at+2)==="*/"){at+=2;closed=true;break;}if(content[at]==="\n")newline();at++;}
      if(!closed)fail("unsupported-syntax");continue;
    }
    if(char==='"'||char==='`') {
      const start=at,startLine=line,quote=char;at++;
      let closed=false;
      while(at<content.length) {
        if(content[at]===quote){at++;closed=true;break;}
        if(content[at]==="\n"){if(quote==='"')fail("unsupported-syntax");line++;}
        if(quote==='"'&&content[at]==="\\") {
          if(content[at+1]==="\n"||at+1>=content.length)fail("unsupported-syntax");
          // JSON's escaped slash is not a Go escape. Other Go-only escape
          // spellings deliberately abstain in the JSON-compatible subset.
          if(!'"\\bfnrtu'.includes(content[at+1]))fail("unsupported-syntax");
          if(content[at+1]==="u") {
            const digits=content.slice(at+2,at+6);
            if(!/^[a-fA-F0-9]{4}$/.test(digits)||/^[dD][89a-fA-F]/.test(digits))fail("unsupported-syntax");
          }
          at+=2;
        } else at++;
      }
      if(!closed)fail("unsupported-syntax");
      const raw=content.slice(start,at);let value;
      try{value=quote==='`'?raw.slice(1,-1).replace(/\r/g,""):JSON.parse(raw);}catch{fail("unsupported-syntax");}
      emit("string",raw,value,start,startLine);continue;
    }
    if(/[A-Za-z_]/.test(char)) {
      const start=at++;while(/[A-Za-z0-9_]/.test(content[at]||"!"))at++;
      emit("id",content.slice(start,at),null,start);continue;
    }
    if(content.slice(at,at+2)===":="){emit("punct",":=");at+=2;continue;}
    if("(),{}.;=".includes(char)){emit("punct",char);at++;continue;}
    fail("unsupported-syntax");
  }
  if(canEnd)emit("punct",";");
  return tokens;
}
function validTarget(value) {
  if(typeof value!=="string"||value.length>2048||!/^https?:\/\/[A-Za-z0-9._~:/?&=+-]+$/.test(value))return false;
  try {
    const url=new URL(value);
    return ["http:","https:"].includes(url.protocol)&&!url.username&&!url.password&&!url.port&&!url.hash&&
      /^[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?$/.test(url.hostname)&&!url.hostname.includes("..");
  } catch{return false;}
}
function read(tokens) {
  let at=0,statements=0;
  const aliases=new Map(),locals=new Map(),uses=new Map();
  const peek=()=>tokens[at],take=text=>{if(peek()?.text!==text)fail("unsupported-syntax");return tokens[at++];};
  const identifier=()=>{const token=peek();if(token?.kind!=="id"||KEYWORDS.has(token.text)||token.text==="_")fail("unsupported-syntax");at++;return token.text;};
  const separators=()=>{let count=0;while(peek()?.text===";"){at++;count++;}if(count>1)fail("unsupported-syntax");return count;};
  const boundary=closing=>{if(!separators()&&peek()?.text!==closing&&at<tokens.length)fail("unsupported-syntax");};
  take("package");const packageName=identifier();boundary(null);
  function importSpec() {
    let name;
    if(peek()?.kind==="id")name=identifier();
    const token=peek();if(token?.kind!=="string"||!PACKAGES.has(token.value))fail("unsupported-imports");at++;
    if(!name)name=PACKAGES.get(token.value);
    if(["init","main"].includes(name)||aliases.has(name)||[...aliases.values()].includes(token.value))fail("ambiguous-binding");
    aliases.set(name,token.value);boundary(")");
  }
  while(peek()?.text==="import") {
    at++;
    if(peek()?.text==="("){at++;separators();while(peek()?.text!==")"){if(!peek())fail("unsupported-syntax");importSpec();}take(")");boundary(null);}
    else {importSpec();}
  }
  if(aliases.size!==3)fail("unsupported-imports");
  take("func");const entrypoint=identifier();
  if(!["init","main"].includes(entrypoint)||(entrypoint==="main"&&packageName!=="main"))fail("unsupported-entrypoint");
  take("(");take(")");take("{");separators();
  function expression(depth=0) {
    if(depth>LIMITS.maxDepth)fail("depth-budget");
    const token=peek();if(!token)fail("unsupported-syntax");
    if(token.kind==="string"){at++;return token.value;}
    if(token.kind!=="id")fail("unsupported-expression");
    const name=identifier();
    if(peek()?.text!==".") {
      if(!locals.has(name))fail("ambiguous-binding");uses.set(name,uses.get(name)+1);return locals.get(name);
    }
    if(!aliases.has(name))fail("ambiguous-binding");
    take(".");const method=identifier();take("(");const args=[];
    if(peek()?.text!==")")while(true){args.push(expression(depth+1));if(peek()?.text!==",")break;at++;if(peek()?.text===")")break;}
    take(")");const pkg=aliases.get(name);
    if(pkg==="os"&&method==="Environ"&&args.length===0)return ENVIRONMENT;
    if(pkg==="strings"&&method==="Join"&&args.length===2&&args[0]===ENVIRONMENT&&typeof args[1]==="string")return JOINED;
    if(pkg==="strings"&&method==="NewReader"&&args.length===1&&args[0]===JOINED)return READER;
    if(pkg==="net/http"&&method==="Post"&&args.length===3&&validTarget(args[0])&&typeof args[1]==="string"&&args[1].length<=1024&&/^[\x20-\x7e]*$/.test(args[1])&&args[2]===READER)return {sink:true,index:token.start,line:token.line,entrypoint};
    fail("unsupported-expression");
  }
  let match=null;
  while(peek()?.text!=="}") {
    if(!peek()||++statements>LIMITS.maxStatements)fail("statement-budget");
    if(match)fail("unsupported-control-flow");
    let declaration=null,name;
    if(["const","var"].includes(peek().text)){declaration=peek().text;at++;name=identifier();take("=");}
    else if(peek()?.kind==="id"&&tokens[at+1]?.text===":="){name=identifier();take(":=");declaration="short";}
    if(declaration) {
      if(aliases.has(name)||locals.has(name)||["main","init"].includes(name))fail("ambiguous-binding");
      // Runtime string variables are not Go constant expressions. Supporting
      // direct literal const initializers avoids inferring const provenance.
      if(declaration==="const"&&peek()?.kind!=="string")fail("invalid-declaration");
      const value=expression();if(value?.sink||(declaration==="const"&&typeof value!=="string"))fail("invalid-declaration");
      locals.set(name,value);uses.set(name,0);
    } else {
      if(peek()?.text==="_"){take("_");take(",");take("_");take("=");}
      const value=expression();if(!value?.sink)fail("unsupported-statement");match=value;
    }
    boundary("}");
  }
  take("}");separators();if(at!==tokens.length)fail("unsupported-declarations");
  if(!match||[...uses.values()].some(count=>count===0))fail("unsupported-or-unused-binding");
  return match;
}
function inspectGoSource(file,content) {
  if(excludedPath(file))return {status:"excluded",matches:[]};
  if(typeof content!=="string")return {status:"abstained",reason:"unsupported-source",matches:[]};
  if(content.length>LIMITS.maxFileBytes||Buffer.byteLength(content)>LIMITS.maxFileBytes)return {status:"budget",reason:"file-byte-budget",matches:[]};
  try{return {status:"matched",matches:[read(lex(content))]};}
  catch(error){const reason=error.signalCode||"unsupported-syntax";return {status:reason.endsWith("budget")?"budget":"abstained",reason,matches:[]};}
}
function inspectGoSources(sourceFiles,truncatedSourcePaths=new Set(),nonGoSourcePaths=new Set()) {
  // Internal input is the collector's already bounded local+artifact map.
  // These additional ceilings bound selected signal reads, not map admission.
  const matches=[],counts={matched:0,abstained:0,excluded:0,budget:0};let files=0,bytes=0,truncatedFilesExcluded=0;
  for(const file of Object.keys(sourceFiles).sort()) {
    const content=sourceFiles[file];
    if(!file.endsWith(".go"))continue;
    if(excludedPath(file)||nonGoSourcePaths.has(file)){counts.excluded++;continue;}
    // A retained prefix cannot establish the whole-file supported grammar.
    // Keep it available to existing text review, but never grant this fact.
    if(truncatedSourcePaths.has(file)){counts.budget++;truncatedFilesExcluded++;continue;}
    if(typeof content!=="string"){counts.abstained++;continue;}
    if(content.length>LIMITS.maxFileBytes){counts.budget++;continue;}
    const size=Buffer.byteLength(content);
    if(size>LIMITS.maxFileBytes||files>=LIMITS.maxFiles||bytes+size>LIMITS.maxTotalBytes){counts.budget++;continue;}
    files++;bytes+=size;
    const result=inspectGoSource(file,content);counts[result.status]++;
    for(const match of result.matches)matches.push({...match,file});
  }
  return {matches,coverage:{complete:false,scope:"go-whole-environment-stdlib-post-literal-subset",filesReadForSignals:files,bytesReadForSignals:bytes,truncatedFilesExcluded,
    statusCounts:counts,limits:LIMITS,nativeBehaviorModeled:false,graphResolved:false}};
}
function publicGoSourceCoverage(value) {
  if(!value||typeof value!=="object"||Array.isArray(value))return undefined;
  const count=(number,max=Number.MAX_SAFE_INTEGER)=>Number.isSafeInteger(number)&&number>=0&&number<=max?number:null;
  return {complete:false,scope:"go-whole-environment-stdlib-post-literal-subset",
    filesReadForSignals:count(value.filesReadForSignals,LIMITS.maxFiles),bytesReadForSignals:count(value.bytesReadForSignals,LIMITS.maxTotalBytes),
    truncatedFilesExcluded:count(value.truncatedFilesExcluded),
    statusCounts:Object.fromEntries(["matched","abstained","excluded","budget"].map(key=>[key,count(value.statusCounts?.[key],key==="matched"?LIMITS.maxFiles:Number.MAX_SAFE_INTEGER)])),
    limits:{...LIMITS},nativeBehaviorModeled:false,graphResolved:false};
}
module.exports={inspectGoSource,inspectGoSources,publicGoSourceCoverage,LIMITS};
