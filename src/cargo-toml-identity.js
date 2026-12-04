"use strict";

// A bounded identity reader, not Cargo configuration evaluation or a complete
// TOML validator. Parse skipped values too: line-looking text inside strings,
// arrays or inline tables must never become a package declaration.
function readPackageFields(content) {
  if (typeof content !== "string" || content.length > 256 * 1024 || Buffer.byteLength(content) > 256 * 1024) return null;
  let at = 0, scope = [], keys = new Set(), packageSeen = false;
  const tables = new Set(), identity = new Map();
  let build = {kind:"absent"}, buildAlias = false,buildContext;
  let libSeen=false,libAlias=false,libProc={kind:"absent"},libPath={kind:"absent"},libName={kind:"absent"},libContextPath,libProcDeclared=false;
  const fail = () => { throw new Error("Unsupported Cargo identity syntax"); };
  function space(lines = false) {
    while (at < content.length) {
      if (content[at] === " " || content[at] === "\t") at++;
      else if (lines && content[at] === "\n") at++;
      else if (lines && content[at] === "\r" && content[at + 1] === "\n") at += 2;
      else if (content[at] === "#") {
        while (at < content.length && content[at] !== "\n" && content[at] !== "\r") {
          if (/[\x00-\x08\x0b-\x1f\x7f]/.test(content[at])) fail();
          at++;
        }
        if (!lines) return;
      } else return;
    }
  }
  function endLine() {
    space();
    if (at === content.length) return;
    if (content[at] === "\r" && content[at + 1] === "\n") at++;
    if (content[at++] !== "\n") fail();
  }
  function string() {
    const quote = content[at], basic = quote === '"';
    const multi = content.slice(at, at + 3) === quote.repeat(3);
    at += multi ? 3 : 1;
    let decoded = "";
    while (at < content.length) {
      const ch = content[at++];
      if (ch === quote) {
        if (!multi) return { kind: basic ? "basic" : "literal", decoded };
        let count = 1;
        while (content[at] === quote) { count++; at++; }
        if (count > 5) fail();
        if (count >= 3) return { kind: "multiline", decoded: null };
        continue;
      }
      if (ch === "\\" && basic) {
        if (multi && /[ \t\r\n]/.test(content[at] || "!")) {
          const start = at;
          while (/[ \t\r\n]/.test(content[at] || "!")) {
            if (content[at] === "\r" && content[at + 1] !== "\n") fail();
            at++;
          }
          if (!content.slice(start, at).includes("\n")) fail();
          continue;
        }
        const escape = content[at++], simple = { b: "\b", t: "\t", n: "\n", f: "\f", r: "\r", '"': '"', "\\": "\\" };
        if (Object.hasOwn(simple, escape)) { if (!multi) decoded += simple[escape]; continue; }
        if (escape !== "u" && escape !== "U") fail();
        const width = escape === "u" ? 4 : 8, hex = content.slice(at, at + width);
        if (hex.length !== width || !/^[a-fA-F0-9]+$/.test(hex)) fail();
        const point = Number.parseInt(hex, 16);
        if (point > 0x10ffff || (point >= 0xd800 && point <= 0xdfff)) fail();
        at += width;
        if (!multi) decoded += String.fromCodePoint(point);
        continue;
      }
      if (ch === "\r") {
        if (!multi || content[at++] !== "\n") fail();
      } else if (ch === "\n") { if (!multi) fail(); }
      else if (/[\x00-\x08\x0b-\x1f\x7f]/.test(ch)) fail();
      if (!multi) decoded += ch;
    }
    fail();
  }
  function keyPath() {
    const path = [], quoted = [];
    while (true) {
      space();
      if (content[at] === '"' || content[at] === "'") {
        const value = string();
        if (value.kind === "multiline") fail();
        path.push(value.decoded); quoted.push(true);
      } else {
        const start = at;
        while (/[A-Za-z0-9_-]/.test(content[at] || "!")) at++;
        if (at === start) fail();
        path.push(content.slice(start, at)); quoted.push(false);
      }
      space();
      if (content[at] !== ".") return { path, quoted };
      at++;
    }
  }
  function value(depth = 0) {
    if (depth > 32) fail();
    space();
    const ch = content[at];
    if (ch === '"' || ch === "'") return string();
    if (ch === "[" || ch === "{") {
      const array = ch === "[", close = array ? "]" : "}", localKeys = new Set();
      at++; space(array);
      if (content[at] === close) { at++; return { kind: "container" }; }
      while (true) {
        if (!array) {
          const key = JSON.stringify(keyPath().path);
          if (localKeys.has(key) || content[at++] !== "=") fail();
          localKeys.add(key);
        }
        value(depth + 1); space(array);
        if (content[at] === close) { at++; return { kind: "container" }; }
        if (content[at++] !== ",") fail();
        space(array);
        if (array && content[at] === close) { at++; return { kind: "container" }; }
      }
    }
    const start = at;
    while (at < content.length && !/[\r\n#,\]}]/.test(content[at])) at++;
    const scalar = content.slice(start, at).replace(/[ \t]+$/, "");
    // Only conservative ordinary scalar spellings are skipped. Date/time
    // ranges and the semantics of unrelated values are not evaluated.
    if (!/^(?:true|false|[+-]?(?:inf|nan)|[+-]?(?:0|[1-9](?:_?\d)*)(?:\.(?:\d(?:_?\d)*))?(?:[eE][+-]?\d(?:_?\d)*)?|0x[\da-fA-F](?:_?[\da-fA-F])*|0o[0-7](?:_?[0-7])*|0b[01](?:_?[01])*|\d{4}-\d{2}-\d{2}(?:[Tt ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[Zz]|[+-]\d{2}:\d{2})?)?|\d{2}:\d{2}:\d{2}(?:\.\d+)?)$/.test(scalar)) fail();
    return { kind: "scalar", decoded:scalar };
  }
  try {
    while (true) {
      space(true);
      if (at === content.length) break;
      if (content[at] === "[") {
        at++;
        const array = content[at] === "[";
        if (array) at++;
        const header = keyPath();
        if (content[at++] !== "]" || (array && content[at++] !== "]")) fail();
        endLine();
        scope = header.path; keys = new Set();
        if(scope[0]==="lib") {
          if(array||header.quoted.some(Boolean)||scope.length!==1)libAlias=true;
          else libSeen=true;
        }
        if (scope[0] === "package") {
          if(scope[1]==="build")buildAlias=true;
          if (array || header.quoted.some(Boolean) || ["name", "version"].includes(scope[1])) fail();
          if (scope.length === 1) { if (packageSeen) fail(); packageSeen = true; }
        }
        const id = JSON.stringify(scope);
        if (!array && tables.has(id)) fail();
        if (!array) tables.add(id);
        continue;
      }
      const key = keyPath();
      if (content[at++] !== "=") fail();
      const parsed = value();
      endLine();
      const id = JSON.stringify(key.path);
      if (keys.has(id)) fail();
      keys.add(id);
      // Root dotted/inline package declarations or identity aliases stay
      // unresolved instead of competing with the supported package table.
      if (!scope.length && key.path[0] === "package") fail();
      if(!scope.length&&key.path[0]==="lib")libAlias=true;
      if(scope.length===1&&scope[0]==="lib"&&["path","name","proc-macro","proc_macro","crate-type"].includes(key.path[0])) {
        if(key.path[0]==="path"&&key.path.length===1&&["basic","literal"].includes(parsed.kind))libContextPath=parsed.decoded;
        if(["proc-macro","proc_macro"].includes(key.path[0])&&parsed.kind==="scalar"&&parsed.decoded==="true")libProcDeclared=true;
        if(key.path.length!==1||key.quoted[0]||["proc_macro","crate-type"].includes(key.path[0]))libAlias=true;
        else if(key.path[0]==="name")libName=["basic","literal"].includes(parsed.kind)&&/^[A-Za-z_][A-Za-z0-9_]*$/.test(parsed.decoded)?{kind:"name",value:parsed.decoded}:{kind:"unresolved"};
        else if(key.path[0]==="path")libPath=["basic","literal"].includes(parsed.kind)?{kind:"path",value:parsed.decoded}:{kind:"unresolved"};
        else libProc=parsed.kind==="scalar"&&["true","false"].includes(parsed.decoded)?{kind:parsed.decoded==="true"?"enabled":"disabled"}:{kind:"unresolved"};
      }
      if (scope.length === 1 && scope[0] === "package" && ["name", "version"].includes(key.path[0])) {
        if (key.path.length !== 1 || key.quoted[0] || parsed.kind !== "basic" || identity.has(key.path[0])) fail();
        identity.set(key.path[0], parsed.decoded);
      }
      if(scope.length===1&&scope[0]==="package"&&key.path[0]==="build") {
        if(key.path.length===1&&["basic","literal"].includes(parsed.kind))buildContext=parsed.decoded;
        if(key.path.length!==1||key.quoted[0])buildAlias=true;
        else if(["basic","literal"].includes(parsed.kind))build={kind:"path",value:parsed.decoded};
        else if(parsed.kind==="scalar"&&["true","false"].includes(parsed.decoded))build={kind:parsed.decoded==="true"?"default":"disabled"};
        else build={kind:"unresolved"};
      }
    }
    if(libName.kind==="unresolved"||["std","proc_macro"].includes(libName.kind==="name"?libName.value:identity.get("name")?.replace(/-/g,"_")))libAlias=true;
    return {packageSeen,name:identity.get("name"),version:identity.get("version"),build:buildAlias?{kind:"unresolved"}:build,buildContext,
      procMacro:libAlias?{kind:"unresolved",...(libProcDeclared&&typeof libContextPath==="string"?{contextCandidate:libContextPath}:{})}:!libSeen?{kind:"absent"}:libProc.kind==="enabled"?(libPath.kind==="unresolved"?{kind:"unresolved"}:{kind:"path",value:libPath.kind==="path"?libPath.value:"src/lib.rs"}):libProc};
  } catch { return null; }
}

function manifestIdentity(content,dep) {
  if(!dep||typeof dep.name!=="string"||typeof dep.version!=="string")return false;
  const fields=readPackageFields(content);
  return !!fields&&fields.packageSeen&&fields.name===dep.name&&fields.version===dep.version;
}
function packageBuildReference(content,{context=false}={}) {
  const fields=readPackageFields(content);
  if(context&&fields?.packageSeen&&fields.build.kind==="unresolved"&&typeof fields.buildContext==="string")return {...fields.build,contextCandidate:fields.buildContext};
  return fields?(fields.packageSeen?fields.build:{kind:"no-package"}):{kind:"unresolved"};
}
function packageSourceRoles(content) {
  const fields=readPackageFields(content);
  return fields?(fields.packageSeen?{kind:"package",procMacro:fields.procMacro}:{kind:"no-package",procMacro:{kind:"absent"}}):{kind:"unresolved",procMacro:{kind:"unresolved"}};
}
module.exports = { manifestIdentity,packageBuildReference,packageSourceRoles };
