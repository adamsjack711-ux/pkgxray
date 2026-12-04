"use strict";
// Trusted parser only. Literal import candidates are not runtime roots, and no
// target module is required/imported/evaluated by this reader.
const acorn = require("./vendor/acorn/acorn");
const LIMITS = Object.freeze({ maxFiles: 100, maxFileBytes: 1024 * 1024, maxSourceBytes: 8 * 1024 * 1024, maxNodes: 200000, maxFileNodes: 50000, maxDepth: 128, maxReferences: 512 });
const BUILTINS = new Set(["child_process", "http", "https", "fs", "path", "util", "url", "os", "crypto", "events", "stream", "buffer", "assert", "module"]);
function discoverInputImports(sources, overrides = {}, largeRootFiles = []) {
  const largeCaps=require("./actions-large-input-flows").LIMITS;
  if(!Array.isArray(largeRootFiles)||new Set(largeRootFiles).size!==largeRootFiles.length||largeRootFiles.length>largeCaps.maxFiles||largeRootFiles.some(file=>typeof file!=="string"||!Object.hasOwn(sources,file)||typeof sources[file]!=="string"||Buffer.byteLength(sources[file])>largeCaps.maxFileBytes)||largeRootFiles.reduce((sum,file)=>sum+Buffer.byteLength(sources[file]),0)>largeCaps.maxTotalBytes)throw new Error("ACTIONS_INPUT_DISCOVERY_LIMIT");
  const largeFiles=new Set(largeRootFiles),parseNotAttempted={size:0,budget:0};let syntaxErrors=0;
  const limits = Object.fromEntries(Object.entries(LIMITS).map(([key, maximum]) => {
    const chosen = overrides[key] ?? maximum;
    if (!Number.isSafeInteger(chosen) || chosen < 1 || chosen > maximum) throw new Error("ACTIONS_INPUT_DISCOVERY_LIMIT");
    return [key, chosen];
  }));
  const imports = [], formats = [], gaps = []; let bytes = 0, nodes = 0;
  const entries = Object.entries(sources);
  if (entries.length > limits.maxFiles) return { imports, formats, gaps: [{ kind: "source-budget" }], nodes, bytes,parseNotAttempted:{size:0,budget:entries.length},syntaxErrors };
  for (const [file, text] of entries) {
    if (typeof text !== "string" || Buffer.byteLength(text) > (largeFiles.has(file)?largeCaps.maxFileBytes:limits.maxFileBytes) || bytes + Buffer.byteLength(text) > limits.maxSourceBytes) { parseNotAttempted[typeof text==="string"&&Buffer.byteLength(text)>(largeFiles.has(file)?largeCaps.maxFileBytes:limits.maxFileBytes)?"size":"budget"]++;gaps.push({ file, kind: "source-budget" }); continue; }
    bytes += Buffer.byteLength(text); let ast;
    try { ast = acorn.parse(text, { ecmaVersion: "latest", sourceType: "module", locations: true, allowReturnOutsideFunction: true, allowHashBang: true }); }
    catch { syntaxErrors++;gaps.push({ file, kind: "parse-error" }); continue; }
    const candidates = [], localGaps = []; let fileNodes = 0, shadowed = false, esmSyntax = false, overflow = false;
    const stack = [[ast, 0, 0]];
    function bound(pattern, names = new Set(["require"])) {
      if (!pattern) return false;
      const pending = [pattern]; let work = 0;
      while (pending.length) {
        if (++work > limits.maxFileNodes) return true;
        const node = pending.pop(); if (!node) continue;
        if (node.type === "Identifier" && names.has(node.name)) return true;
        if (node.type === "RestElement") pending.push(node.argument);
        if (node.type === "AssignmentPattern") pending.push(node.left);
        if (node.type === "ArrayPattern") pending.push(...node.elements);
        if (node.type === "ObjectPattern") for (const item of node.properties) pending.push(item.value || item.argument);
      }
      return false;
    }
    while (stack.length) {
      const [node, depth, functionDepth] = stack.pop();
      const childFunctionDepth = functionDepth + (node.type.includes("Function") ? 1 : 0);
      if (++nodes > limits.maxNodes || ++fileNodes > limits.maxFileNodes || depth > limits.maxDepth) { overflow = true; break; }
      if (functionDepth === 0 && (node.type === "AwaitExpression" || (node.type === "ForOfStatement" && node.await))) esmSyntax = true;
      if (node.type.startsWith("Import") && node.local?.name === "require") shadowed = true;
      if (node.type === "ImportDeclaration" || node.type.startsWith("Export") || (node.type === "MetaProperty" && node.meta.name === "import")) esmSyntax = true;
      if ((node.type === "VariableDeclarator" && bound(node.id)) || ((node.type.includes("Function") || node.type === "CatchClause") && ((node.params || [node.param]).some(pattern => bound(pattern)))) || ((["FunctionDeclaration", "FunctionExpression", "ClassDeclaration", "ClassExpression"].includes(node.type)) && node.id?.name === "require") || ((node.type === "AssignmentExpression" || node.type === "UpdateExpression") && (node.left || node.argument)?.name === "require")) shadowed = true;
      if (["ImportDeclaration", "ExportNamedDeclaration", "ExportAllDeclaration"].includes(node.type) && node.source) candidates.push({ from: file, request: node.source.value, kind: "esm", line: node.loc.start.line });
      if (node.type === "ImportExpression") localGaps.push({ file, line: node.loc.start.line, kind: "dynamic-loader" });
      if (node.type === "CallExpression" && node.callee.type === "Identifier" && node.callee.name === "require") {
        if (node.arguments.length === 1 && node.arguments[0].type === "Literal" && typeof node.arguments[0].value === "string") candidates.push({ from: file, request: node.arguments[0].value, kind: "cjs", line: node.loc.start.line });
        else localGaps.push({ file, line: node.loc.start.line, kind: "dynamic-loader" });
      }
      for (const [key, value] of Object.entries(node)) {
        if (["loc", "start", "end"].includes(key)) continue;
        if (Array.isArray(value)) { for (let n = value.length - 1; n >= 0; n--) if (value[n]?.type) stack.push([value[n], depth + 1, childFunctionDepth]); }
        else if (value?.type) stack.push([value, depth + 1, childFunctionDepth]);
      }
    }
    if (overflow || imports.length + candidates.length > limits.maxReferences) { gaps.push({ file, kind: "ast-budget" }); continue; }
    let cjsCompatible = !esmSyntax;
    // Lexical wrapper redeclarations are ESM-only syntax detection cases even
    // when parsing standalone script text would otherwise succeed.
    const wrapperNames = new Set(["require", "module", "exports", "__dirname", "__filename"]);
    for (const node of ast.body) if ((node.type === "VariableDeclaration" && node.kind !== "var" && node.declarations.some(declaration => bound(declaration.id, wrapperNames))) || (node.type === "ClassDeclaration" && wrapperNames.has(node.id?.name))) cjsCompatible = false;
    formats.push({ file, cjsCompatible, esmSyntax }); gaps.push(...localGaps);
    for (const candidate of candidates) {
      if (typeof candidate.request !== "string" || candidate.request.length > 1024) { gaps.push({ file, line:candidate.line, kind:"invalid-literal-path" }); continue; }
      if (candidate.kind === "cjs" && shadowed) { gaps.push({ file, line: candidate.line, kind: "shadowed-loader" }); continue; }
      const name = candidate.request.replace(/^node:/, "");
      if (BUILTINS.has(name)) continue;
      if (!candidate.request.startsWith("./") && !candidate.request.startsWith("../")) { gaps.push({ file, line: candidate.line, kind: "external-module" }); continue; }
      imports.push(candidate);
    }
  }
  return { imports, formats, gaps, nodes, bytes,parseNotAttempted,syntaxErrors };
}
module.exports = { discoverInputImports, LIMITS };
