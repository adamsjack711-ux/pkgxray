"use strict";

// A small, pure syntax signal, not a Python parser, interpreter or taint engine.
// No imports, network, file reads, decoding or target execution occur here.
const MAX_SOURCE_UNITS = 1024 * 1024;
const MAX_TOKENS = 50000;
const MAX_FINDINGS = 20;
const DECODERS = new Set([
  "base64.b64decode", "base64.b85decode", "base64.a85decode", "marshal.loads",
  "zlib.decompress", "lzma.decompress", "codecs.decode", "binascii.unhexlify",
  "binascii.a2b_base64", "bytes.fromhex"
]);
const FETCHERS = new Set(["urllib.request.urlopen", "requests.get", "requests.post"]);
const MODULES = new Set(["base64", "marshal", "zlib", "lzma", "codecs", "binascii", "urllib.request", "requests"]);
const startName = c => Boolean(c && /[A-Za-z_\u0080-\uffff]/.test(c));
const partName = c => Boolean(c && /[A-Za-z_0-9\u0080-\uffff]/.test(c));

function lex(content) {
  const tokens = [], limitations = new Set();
  let index = 0, line = 1, malformed = false, dynamicStrings = false;
  const add = (kind, value, start, end, firstLine, extra = {}) => tokens.push({ kind, value, start, end, line: firstLine, ...extra });
  while (index < content.length) {
    if (tokens.length >= MAX_TOKENS) return { tokens: [], limitations: ["Python token limit reached; behavioral patterns were not classified"], malformed: true };
    const char = content[index];
    if (char === "\n" || char === "\r") {
      const start = index++; if (char === "\r" && content[index] === "\n") index++;
      add("newline", "\n", start, index, line++); continue;
    }
    if (/\s/.test(char)) { index++; continue; }
    if (char === "#") { while (index < content.length && !/[\r\n]/.test(content[index])) index++; continue; }
    if (char === "\\" && /[\r\n]/.test(content[index + 1] || "")) {
      index++; if (content[index++] === "\r" && content[index] === "\n") index++; line++; continue;
    }
    let prefix = "", quoteIndex = index;
    if (startName(char)) {
      let end = index + 1; while (partName(content[end])) end++;
      const name = content.slice(index, end);
      if (/^(?:r|u|b|br|rb|f|fr|rf|t|tr|rt)$/i.test(name) && /['"]/.test(content[end] || "")) { prefix = name.toLowerCase(); quoteIndex = end; }
      else { add("name", name, index, end, line); index = end; continue; }
    }
    if (content[quoteIndex] === "'" || content[quoteIndex] === '"') {
      const start = index, firstLine = line, quote = content[quoteIndex];
      const triple = content.slice(quoteIndex, quoteIndex + 3) === quote.repeat(3), width = triple ? 3 : 1;
      let cursor = quoteIndex + width, closed = false;
      for (; cursor < content.length;) {
        if (content.slice(cursor, cursor + width) === quote.repeat(width)) { cursor += width; closed = true; break; }
        if (!triple && /[\r\n]/.test(content[cursor])) break;
        if (content[cursor] === "\\") {
          cursor++;
          if (content[cursor] === "\r" && content[cursor + 1] === "\n") { cursor += 2; line++; }
          else { if (/[\r\n]/.test(content[cursor] || "")) line++; cursor++; }
          continue;
        }
        if (content[cursor] === "\r") { if (content[cursor + 1] === "\n") cursor++; line++; }
        else if (content[cursor] === "\n") line++;
        cursor++;
      }
      if (!closed) { malformed = true; limitations.add("Unterminated Python string; behavioral patterns were not classified"); break; }
      if (/[ft]/.test(prefix)) { dynamicStrings = true; limitations.add("Interpolated/template strings are opaque; bindings and behavior were not classified"); }
      add("string", "", start, cursor, firstLine, { prefix, quoteIndex, width }); index = cursor; continue;
    }
    if (/\d/.test(char)) {
      const start = index++; while (/[\w.]/.test(content[index] || "")) index++;
      add("number", content.slice(start, index), start, index, line); continue;
    }
    const pair = content.slice(index, index + 2);
    if ([":=", "==", "!=", "<=", ">=", "+=", "-=", "*=", "/=", "%=", "|=", "&=", "^=", "->", "**", "//"].includes(pair)) {
      add("punct", pair, index, index + 2, line); index += 2;
    } else { add("punct", char, index, index + 1, line); index++; }
  }
  const stack = [], close = { ")": "(", "]": "[", "}": "{" };
  for (const token of tokens) {
    if (["(", "[", "{"].includes(token.value)) stack.push(token.value);
    if (Object.hasOwn(close, token.value) && stack.pop() !== close[token.value]) malformed = true;
  }
  if (stack.length) malformed = true;
  if (malformed) limitations.add("Malformed or unsupported Python lexical structure; behavioral patterns were not classified");
  return { tokens, limitations: [...limitations], malformed, dynamicStrings };
}

function statements(tokens) {
  const out = []; let statement = [], depth = 0;
  for (const token of tokens) {
    if (["(", "[", "{"].includes(token.value)) depth++;
    if ([")", "]", "}"].includes(token.value)) depth--;
    if ((token.kind === "newline" || token.value === ";") && depth === 0) { if (statement.length) out.push(statement); statement = []; }
    else if (token.kind !== "newline") statement.push(token);
  }
  if (statement.length) out.push(statement);
  return out;
}

function bindings(tokens) {
  const trusted = new Map([["bytes", { canonical: "bytes", at: -1 }], ["compile", { canonical: "compile", at: -1 }]]);
  const statementsList = statements(tokens), imported = new Map(), limitations = new Set();
  let ambiguous = false;
  for (const statement of statementsList) {
    const values = statement.map(t => t.value);
    if (values.includes("builtins") || values.includes("__builtins__")) { ambiguous = true; limitations.add("Builtins namespace access leaves Python bindings unresolved"); }
    if (values[0] === "import") {
      for (const group of values.slice(1).join(" ").split(",")) {
        const words = group.trim().split(/\s+/), as = words.indexOf("as");
        const module = words.slice(0, as < 0 ? words.length : as).join("");
        const name = as < 0 ? module.split(".")[0] : words[as + 1];
        if (!name) continue;
        if (!imported.has(name)) imported.set(name, []);
        imported.get(name).push({ module, alias: as >= 0, at: statement[0].start });
        if (as < 0 && MODULES.has(module)) trusted.set(name, { canonical: name, at: statement[0].start, module });
      }
    } else if (values[0] === "from") {
      const at = values.indexOf("import"), module = values.slice(1, at).join("");
      if (at < 0) continue;
      if (values.slice(at + 1).includes("*")) { ambiguous = true; limitations.add("Wildcard imports leave Python bindings unresolved"); continue; }
      const names = values.slice(at + 1);
      if (names.some(v => ["(", ")"].includes(v))) { ambiguous = true; limitations.add("Parenthesized from-import bindings are outside the supported subset"); continue; }
      for (const group of names.join(" ").split(",")) {
        const words = group.trim().split(/\s+/), name = words[0], alias = words[1] === "as", local = alias ? words[2] : name;
        if (!/^[A-Za-z_]\w*$/.test(name) || (alias ? words.length !== 3 || !/^[A-Za-z_]\w*$/.test(local || "") : words.length !== 1)) { ambiguous = true; limitations.add("Unsupported from-import syntax leaves Python bindings unresolved"); continue; }
        if (!local) continue;
        if (!imported.has(local)) imported.set(local, []);
        imported.get(local).push({ module: `${module}.${name}`, alias, at: statement[0].start });
        if (!alias && (DECODERS.has(`${module}.${name}`) || FETCHERS.has(`${module}.${name}`))) trusted.set(local, { canonical: `${module}.${name}`, at: statement[0].start });
      }
    }
  }
  const watched = new Set(["exec", "eval", ...trusted.keys()]), rebound = new Set();
  for (const [name, records] of imported) {
    if (watched.has(name) && (records.length !== 1 || records[0].alias || !trusted.has(name))) rebound.add(name);
    // Importing any symbol called exec/eval replaces the builtin.
    if (["exec", "eval", "bytes", "compile"].includes(name)) rebound.add(name);
  }
  for (const statement of statementsList) {
    const values = statement.map(t => t.value), names = statement.filter(t => t.kind === "name");
    if (["import", "from"].includes(values[0])) continue;
    if (values.includes("import")) { ambiguous = true; limitations.add("Conditional on-line import bindings are outside the supported subset"); }
    if (statement.some(t => ["globals", "locals", "vars", "setattr", "delattr", "builtins", "__builtins__", "__dict__"].includes(t.value))) {
      ambiguous = true; limitations.add("Dynamic namespace/object access leaves Python bindings unresolved");
    }
    if (["del", "global", "nonlocal", "case"].includes(values[0])) {
      for (const token of names) if (watched.has(token.value)) rebound.add(token.value);
    }
    const prefix = new Set();
    const boundedTargets = (begin, endValue) => {
      let end = begin;
      for (; end < Math.min(statement.length, begin + 256); end++) if (values[end] === endValue) break;
      if (values[end] !== endValue) { ambiguous = true; limitations.add("Python binding syntax exceeded the conservative inspection subset"); return; }
      for (let j = begin; j < end; j++) if (watched.has(values[j])) rebound.add(values[j]);
    };
    for (let i = 0; i < statement.length; i++) {
      const value = values[i];
      if (statement[i].kind === "name" && watched.has(value)) {
        prefix.add(value);
        if (values[i + 1] === ":") rebound.add(value);
      }
      if (["=", ":=", "+=", "-=", "*=", "/=", "%=", "|=", "&=", "^="].includes(value)) for (const name of prefix) rebound.add(name);
      if (["def", "class"].includes(value) && watched.has(values[i + 1])) rebound.add(values[i + 1]);
      if (value === "def" && (i === 0 || (i === 1 && values[0] === "async"))) {
        // Match the whole parameter list, not a colon inside an annotation or
        // a closing parenthesis belonging to a default-value call.
        let begin = i + 1;
        while (begin < Math.min(statement.length, i + 32) && values[begin] !== "(") begin++;
        let nesting = 0, end = begin;
        for (; end < Math.min(statement.length, begin + 256); end++) {
          if (values[end] === "(") nesting++;
          if (values[end] === ")" && --nesting === 0) break;
          if (watched.has(values[end])) rebound.add(values[end]);
        }
        if (values[begin] !== "(" || values[end] !== ")" || nesting !== 0) { ambiguous = true; limitations.add("Python parameter bindings exceeded the conservative inspection subset"); }
      }
      if (value === "lambda" || value === "for") boundedTargets(i + 1, value === "for" ? "in" : ":");
      if (value === "as") {
        if (watched.has(values[i + 1])) rebound.add(values[i + 1]);
        else if (values[i + 1] === "(") boundedTargets(i + 2, ")");
      }
    }
  }
  if (rebound.size) limitations.add("Rebound, aliased or shadowed Python names were excluded from high-confidence patterns");
  return { trusted, rebound, ambiguous, limitations: [...limitations] };
}

function parseExpression(tokens, cursor, state, depth = 0, grouped = false) {
  if (depth > 64 || ++state.work > 200000) { state.exhausted = true; return null; }
  const skip = () => { if (grouped) while (tokens[cursor]?.kind === "newline") cursor++; };
  skip(); let token = tokens[cursor], node;
  if (!token) return null;
  if (token.value === "(") {
    const inner = parseExpression(tokens, cursor + 1, state, depth + 1, true);
    if (!inner) return null;
    cursor = inner.cursor; while (tokens[cursor]?.kind === "newline") cursor++;
    if (tokens[cursor]?.value !== ")") return null;
    cursor++; node = inner.node;
  } else if (["name", "string", "number"].includes(token.kind)) { node = { type: token.kind, token }; cursor++; }
  else return null;
  let chain = 0;
  while (true) {
    if (++chain > 128) { state.exhausted = true; return null; }
    skip(); token = tokens[cursor];
    if (token?.value === "." && tokens[cursor + 1]?.kind === "name") {
      node = { type: "attribute", object: node, property: tokens[cursor + 1].value }; cursor += 2;
    } else if (token?.value === "(") {
      cursor++; const args = [];
      while (tokens[cursor]?.kind === "newline") cursor++;
      while (tokens[cursor]?.value !== ")") {
        if (args.length >= 16) return null;
        const arg = parseExpression(tokens, cursor, state, depth + 1, true);
        if (!arg) return null;
        args.push(arg.node); cursor = arg.cursor;
        while (tokens[cursor]?.kind === "newline") cursor++;
        if (tokens[cursor]?.value === ")") break;
        if (tokens[cursor]?.value !== ",") return null;
        cursor++; while (tokens[cursor]?.kind === "newline") cursor++;
      }
      if (tokens[cursor]?.value !== ")") return null;
      cursor++; node = { type: "call", callee: node, args };
    } else break;
  }
  return { node, cursor };
}
function dotted(node) {
  if (node?.type === "name") return [node.token.value];
  if (node?.type === "attribute") { const base = dotted(node.object); return base ? [...base, node.property] : null; }
  return null;
}
function literal(node, content) {
  if (node?.type !== "string" || /[ft]/.test(node.token.prefix)) return null;
  const t = node.token, value = content.slice(t.quoteIndex + t.width, t.end - t.width);
  return { value: value.includes("\\") ? null : value, bytes: t.prefix.includes("b") };
}
function canonical(node, scope, at) {
  const parts = dotted(node); if (!parts || scope.rebound.has(parts[0])) return null;
  const binding = scope.trusted.get(parts[0]);
  if (!binding || binding.at > at) return null;
  const name = [binding.canonical, ...parts.slice(1)].join(".");
  if (name.startsWith("urllib.request.") && binding.module !== "urllib.request" && parts[0] === "urllib") return null;
  return name;
}
function sourceKind(node, scope, at, content, depth = 0) {
  if (!node || depth > 64) return null;
  if (node.type === "call") {
    const name = canonical(node.callee, scope, at);
    if (DECODERS.has(name) && node.args.length === 1 && (literal(node.args[0], content) || sourceKind(node.args[0], scope, at, content, depth + 1))) return "decoded";
    if (name === "compile" && node.args.length === 3 && ["exec", "eval", "single"].includes(literal(node.args[2], content)?.value) && !literal(node.args[2], content)?.bytes) return sourceKind(node.args[0], scope, at, content, depth + 1);
    if (node.callee.type === "attribute" && node.callee.property === "decode" && node.args.length === 0) return sourceKind(node.callee.object, scope, at, content, depth + 1);
    if (node.callee.type === "attribute" && node.callee.property === "read" && node.args.length === 0 && node.callee.object.type === "call") {
      const fetch = node.callee.object, fetchName = canonical(fetch.callee, scope, at), url = literal(fetch.args[0], content);
      if (fetchName === "urllib.request.urlopen" && fetch.args.length === 1 && url && !url.bytes && /^https?:\/\//i.test(url.value || "")) return "network-fetched";
    }
  }
  if (node.type === "attribute" && ["text", "content"].includes(node.property) && node.object.type === "call") {
    const fetch = node.object, name = canonical(fetch.callee, scope, at), url = literal(fetch.args[0], content);
    if (["requests.get", "requests.post"].includes(name) && fetch.args.length === 1 && url && !url.bytes && /^https?:\/\//i.test(url.value || "")) return "network-fetched";
  }
  return null;
}

function startupFindings(filePath, content) {
  const findings = [], limitations = [];
  const normalized = filePath.replace(/\\/g, "/");
  const eligible = /^[^/]+\.(?:pth|start)$/i.test(normalized) || /^[^/]+\.data\/(?:purelib|platlib)\/[^/]+\.(?:pth|start)$/i.test(normalized);
  if (!eligible) return { findings, limitations: ["Nested startup configuration was not treated as automatic site-packages startup"] };
  const pth = /\.pth$/i.test(normalized);
  const lines = content.split(/\r\n|\r|\n/);
  for (let index = 0; index < lines.length; index++) {
    if (findings.length >= MAX_FINDINGS) { limitations.push("Python finding limit reached"); break; }
    const line = lines[index];
    if (pth ? !/^import[ \t]/.test(line) : !/^[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*:[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*$/.test(line.trim())) continue;
    findings.push({ severity: "medium", category: "python-startup-hook", file: filePath, line: index + 1,
      snippet: line.slice(0, 300), rationale: pth
        ? "This potential site-packages .pth file contains an executable import line. Python startup can execute such lines; installation location, interpreter version, matching .start suppression and imported behavior were not established."
        : "This potential site-packages .start file names a startup callable for supporting Python versions. Installation location, interpreter support and callable behavior were not established." });
  }
  return { findings, limitations };
}

function inspectPythonBehavior(filePath, content) {
  const findings = [], limitations = new Set();
  if (typeof filePath !== "string" || typeof content !== "string") return { findings, limitations: ["Python behavioral input must be source text with a file path"] };
  if (content.length > MAX_SOURCE_UNITS) return { findings, limitations: ["Python source limit reached; behavioral patterns were not classified"] };
  if (/\.(?:pth|start)$/i.test(filePath)) return startupFindings(filePath, content);
  if (!/\.py$/i.test(filePath)) return { findings, limitations: [] };
  const view = lex(content); view.limitations.forEach(l => limitations.add(l));
  if (view.malformed || view.dynamicStrings) return { findings, limitations: [...limitations] };
  const scope = bindings(view.tokens); scope.limitations.forEach(l => limitations.add(l));
  if (scope.ambiguous) return { findings, limitations: [...limitations] };
  const state = { work: 0, exhausted: false };
  for (let index = 0; index < view.tokens.length; index++) {
    const token = view.tokens[index];
    if (token.kind !== "name" || !["exec", "eval"].includes(token.value) || view.tokens[index + 1]?.value !== "(" || view.tokens[index - 1]?.value === "." || scope.rebound.has(token.value)) continue;
    const parsed = parseExpression(view.tokens, index, state);
    if (state.exhausted) { limitations.add("Python expression work limit reached"); break; }
    if (!parsed || parsed.node.type !== "call" || parsed.node.callee.type !== "name" || parsed.node.callee.token !== token || !parsed.node.args.length) { limitations.add("Dynamic-execution expression outside the supported nested subset was not classified"); continue; }
    const source = sourceKind(parsed.node.args[0], scope, token.start, content);
    if (!source) { limitations.add("Dynamic-execution input outside the supported nested subset was not classified"); continue; }
    findings.push({ severity: "high", category: "code-execution", file: filePath, line: token.line,
      snippet: content.slice(token.start, Math.min(content.length, token.start + 300)),
      rationale: `Python source directly spells a ${source} source-expression pattern nested in ${token.value}(). This is a dynamic payload execution signal; binding provenance, reachability, actual runtime values, execution and payload behavior remain unresolved.` });
    if (findings.length >= MAX_FINDINGS) { limitations.add("Python finding limit reached"); break; }
  }
  return { findings, limitations: [...limitations] };
}
module.exports = { inspectPythonBehavior };
