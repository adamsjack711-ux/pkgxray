"use strict";

const { parseModule } = require("./js-parse");

// Bounded abstract interpretation. These values describe source; they never
// execute it. REVIEW means a modeled sensitive value reaches an outbound sink.
const SECRET = 1, REMOTE = 2, ENV = 4;
// Experimental journaled evaluation (PKGXRAY_FLOW_JOURNAL=1). Branches, loops,
// try and switch run on the live heap instead of copying it. The first write
// to each heap object that existed when a journal opened saves its contents;
// arm A's writes are set aside and undone before arm B runs, then only the
// objects either arm wrote are joined in place. Objects made while a journal
// is open carry a birth serial (S); an object without one is older than every
// open journal. Default mode never opens a journal.
const JOURNAL = process.env.PKGXRAY_FLOW_JOURNAL === '1';
const journals = [];
const born = new WeakMap(), jstamp = new WeakMap();
let serial = 0, jserial = 0;
const S = o => { if (journals.length) born.set(o, ++serial); return o; };
const shapeOf = o => o instanceof Map ? 'map' : Array.isArray(o) ? 'arr' : o instanceof Scope ? 'scope' : 'obj';
function snap(o) {
  const shape = shapeOf(o);
  return { shape, content: shape === 'map' ? new Map(o) : shape === 'arr' ? o.slice() : { ...o } };
}
function restore(o, { shape, content }) {
  if (shape === 'map') { o.clear(); for (const [k, v] of content) o.set(k, v); }
  else if (shape === 'arr') { o.length = 0; o.length = content.length; for (let i = 0; i < content.length; i++) if (i in content) o[i] = content[i]; }
  else { for (const k of Object.keys(o)) delete o[k]; Object.assign(o, content); }
}
// Write barrier: call before mutating a heap object.
function w(o) {
  if (!journals.length) return;
  const stamp = jstamp.get(o) || 0, inner = journals[journals.length - 1].serial;
  if (stamp >= inner) return;
  const b = born.get(o) || 0;
  for (let j = journals.length - 1; j >= 0; j--) {
    if (stamp >= journals[j].serial) break;
    if (b < journals[j].start) journals[j].log.push([o, snap(o)]);
  }
  jstamp.set(o, inner);
}
function openJournal(start = serial + 1) { journals.push({ start, serial: ++jserial, log: [] }); }
const clean = () => S({ bits: 0 });
const tagged = kind => S({ bits: 0, kind });
const literal = value => S({ bits: 0, value });
const { SECRET_ENV_NAME_RE } = require("./credential-targets");
const secretKey = key => SECRET_ENV_NAME_RE.test(key);
function stateContext() { return { copies: new Map(), joins: new Map(), work: 0 }; }
function stateTick(context, depth) {
  if (++context.work > 40000 || depth > 128) throw new Error('flow state budget');
}
// Copy the abstract heap, not just binding maps. One memo preserves aliases,
// closure environments and cycles within a snapshot, never across branches.
function copyState(value, context = stateContext(), depth = 0) {
  if (!value || typeof value !== 'object') return value;
  const previous = context.copies.get(value);
  if (previous !== undefined) return previous;
  stateTick(context, depth);
  if (value instanceof Map) {
    const out = S(new Map());
    context.copies.set(value, out);
    for (const [key, item] of value) out.set(key, item && typeof item === 'object' ? copyState(item, context, depth + 1) : item);
    return out;
  }
  // One key list per node: this function runs for every node of every
  // snapshot, so repeated Object.keys calls dominated its cost.
  const keys = Object.keys(value);
  // Most nodes in a captured scope are unbound closures or scalar flow
  // values. Copy those records directly, retaining the shared memo for cycles.
  if (value.kind === 'function' && value.node && value.scope && keys.length === 4) {
    const out = S({ bits: value.bits, kind: 'function', node: value.node, scope: null });
    context.copies.set(value, out);
    out.scope = copyState(value.scope, context, depth + 1);
    return out;
  }
  if (value.bits !== undefined && keys.length === 1) {
    const out = S({ bits: value.bits });
    context.copies.set(value, out);
    return out;
  }
  const out = value instanceof Scope ? new Scope() : Array.isArray(value) ? S([]) : S({});
  context.copies.set(value, out);
  // Primitive fields (bits, kind, value) are returned unchanged by copyState
  // without counting work, so they are assigned directly.
  for (const key of keys) {
    const item = value[key];
    out[key] = key === 'node' || !item || typeof item !== 'object' ? item : copyState(item, context, depth + 1);
  }
  return out;
}
// Two copies of one state, exactly as two consecutive copyState calls with
// fresh contexts would make them, from a single traversal. Returns { a, b }
// for an object (memoized, so aliases and cycles map consistently in both
// copies). One work counter is exact: the second copyState would visit the
// same nodes in the same order, so it could only exceed the budget where the
// first already had.
function copyStatePair(value, context, depth) {
  const previous = context.copies.get(value);
  if (previous !== undefined) return previous;
  stateTick(context, depth);
  if (value instanceof Map) {
    const pair = { a: S(new Map()), b: S(new Map()) };
    context.copies.set(value, pair);
    for (const [key, item] of value) {
      if (item && typeof item === 'object') {
        const copies = copyStatePair(item, context, depth + 1);
        pair.a.set(key, copies.a); pair.b.set(key, copies.b);
      } else {
        pair.a.set(key, item); pair.b.set(key, item);
      }
    }
    return pair;
  }
  const keys = Object.keys(value);
  if (value.kind === 'function' && value.node && value.scope && keys.length === 4) {
    const pair = {
      a: S({ bits: value.bits, kind: 'function', node: value.node, scope: null }),
      b: S({ bits: value.bits, kind: 'function', node: value.node, scope: null })
    };
    context.copies.set(value, pair);
    const scopes = copyStatePair(value.scope, context, depth + 1);
    pair.a.scope = scopes.a; pair.b.scope = scopes.b;
    return pair;
  }
  if (value.bits !== undefined && keys.length === 1) {
    const pair = { a: S({ bits: value.bits }), b: S({ bits: value.bits }) };
    context.copies.set(value, pair);
    return pair;
  }
  const pair = value instanceof Scope ? { a: new Scope(), b: new Scope() }
    : Array.isArray(value) ? { a: S([]), b: S([]) } : { a: S({}), b: S({}) };
  context.copies.set(value, pair);
  for (const key of keys) {
    const item = value[key];
    if (key === 'node' || !item || typeof item !== 'object') {
      pair.a[key] = item; pair.b[key] = item;
    } else {
      const copies = copyStatePair(item, context, depth + 1);
      pair.a[key] = copies.a; pair.b[key] = copies.b;
    }
  }
  return pair;
}
// Memo of joins already built in this context, keyed by the ordered tuple of
// joined identities. Returns the join object; joinMemo.seen reports whether it
// already existed (a module field rather than a result array: this runs for
// every join).
function joinMemo(values, context, create) {
  let table = context.joins;
  for (const value of values) {
    if (!table.has(value)) table.set(value, new Map());
    table = table.get(value);
  }
  if (table.has(null)) { joinMemo.seen = true; return table.get(null); }
  const out = create(); table.set(null, out); joinMemo.seen = false; return out;
}
function merge(...values) { return joinValues(values, stateContext()); }
// Loop form of the join; it runs for every value of every branch join, so it
// avoids the intermediate arrays and closures of filter/every/flatMap. Order
// of first appearance is preserved everywhere it was observable (alternatives,
// prop keys), and missing entries still join against fresh clean() values.
function joinValues(values, context, depth = 0) {
  const present = [];
  for (const v of values) if (v) present.push(v);
  const count = present.length;
  if (count === 1) return present[0];
  const first = present[0];
  let identical = count > 0, functions = count > 0, sameKind = count > 0, sameValue = count > 0;
  let callable = false, hasProps = false, hasElements = false, bits = 0;
  for (const v of present) {
    if (v !== first) identical = false;
    if (!(v.kind === 'function' && v.node === first.node)) functions = false;
    if (v.node || v.target || v.kind === 'alternatives') callable = true;
    if (v.kind !== first.kind) sameKind = false;
    if (!(Object.hasOwn(v, 'value') && v.value === first.value)) sameValue = false;
    if (v.props) hasProps = true;
    if (v.elements) hasElements = true;
    bits |= v.bits;
  }
  if (identical) return first;
  stateTick(context, depth);
  const out = joinMemo(present, context, () => (S({ bits })));
  if (joinMemo.seen) return out;
  if (functions) {
    out.kind = 'function'; out.node = first.node;
    const scopes = [];
    for (const v of present) scopes.push(v.scope);
    out.scope = joinStates(null, scopes, context, depth + 1);
  }
  // A callable is more than its kind: dropping node/scope/target at a branch
  // join produced malformed functions and TypeErrors on ordinary TS helpers.
  else if (callable) {
    const unique = new Set();
    let overflow = false;
    for (const v of present) {
      const options = v.alternatives || [v];
      if (Array.isArray(options)) { for (let i = 0; i < options.length; i++) if (i in options) unique.add(options[i]); }
      else unique.add(options);
      if (v.overflow) overflow = true;
    }
    const alternatives = [...unique];
    out.kind = 'alternatives';
    out.alternatives = S(alternatives.slice(0, 16));
    out.overflow = alternatives.length > 16 || overflow;
    return out;
  }
  if (sameKind) out.kind = first.kind;
  if (sameValue) out.value = first.value;
  const keys = new Set();
  for (const v of present) if (v.props) for (const k of v.props.keys()) keys.add(k);
  if (keys.size || hasProps) {
    const entries = [];
    for (const k of keys) {
      const items = [];
      for (const v of present) items.push(v.props?.get(k) || clean());
      entries.push([k, joinValues(items, context, depth + 1)]);
    }
    out.props = S(new Map(entries));
  }
  if (hasElements) {
    let length = 0;
    for (const v of present) length = Math.max(length, v.elements?.length || 0);
    const elements = S(new Array(length));
    for (let i = 0; i < length; i++) {
      const items = [];
      for (const v of present) items.push(v.elements?.[i] || clean());
      elements[i] = joinValues(items, context, depth + 1);
    }
    out.elements = elements;
  }
  return out;
}
// Journal mode: the in-place join of one object's contents after arm A (a) and
// arm B (b). Mirrors merge_ent in the Rust port exactly.
function mergeContent(shape, a, b, context) {
  if (shape === 'map') {
    const keys = [...a.keys()];
    for (const k of b.keys()) if (!a.has(k)) keys.push(k);
    const out = new Map();
    for (const k of keys) {
      const x = a.get(k) || clean();
      const y = b.get(k) || clean();
      out.set(k, joinValues([x, y], context, 1));
    }
    return out;
  }
  if (shape === 'arr') {
    const length = Math.max(a.length, b.length), out = [];
    out.length = length;
    for (let i = 0; i < length; i++) {
      let x = a[i], y = b[i];
      if (x === undefined && y === undefined) continue;
      x ||= clean(); y ||= clean();
      out[i] = joinValues([x, y], context, 1);
    }
    return out;
  }
  if (shape === 'obj') {
    const keys = Object.keys(a);
    for (const k of Object.keys(b)) if (!Object.hasOwn(a, k)) keys.push(k);
    const out = {};
    const isRef = (k, v) => k !== 'node' && v !== null && typeof v === 'object';
    for (const k of keys) {
      const hasA = Object.hasOwn(a, k), hasB = Object.hasOwn(b, k), x = a[k], y = b[k];
      if (hasA && hasB) {
        if (x === y) out[k] = x;
        else if (k === 'bits') out[k] = (typeof x === 'number' ? x : 0) | (typeof y === 'number' ? y : 0);
        else if (isRef(k, x) && isRef(k, y)) out[k] = mergeRefs(x, y, context);
      } else if (k === 'bits' || k === 'props' || k === 'elements') out[k] = hasA ? x : y;
    }
    return out;
  }
  return b;
}
// Two different values of one field: two maps or two arrays merge entry-wise
// into a new container; anything else is joined as a value.
function mergeRefs(x, y, context) {
  if (x instanceof Map && y instanceof Map) return S(mergeContent('map', x, y, context));
  if (Array.isArray(x) && Array.isArray(y)) return S(mergeContent('arr', x, y, context));
  return joinValues([x, y], context, 1);
}
// Join, in place, every object in `log` (pairs of object and saved contents):
// its saved contents (A) with its contents now (B).
function journalMerge(log, context, count = log.length) {
  for (let i = 0; i < count; i++) {
    const [o, old] = log[i];
    const merged = mergeContent(old.shape, old.content, snap(o).content, context);
    w(o); restore(o, { shape: old.shape, content: merged });
  }
}
function joinStates(dest, scopes, context = stateContext(), depth = 0) {
  let any = false;
  for (const s of scopes) if (s) { any = true; break; }
  if (!any) return null;
  stateTick(context, depth);
  const out = joinMemo(scopes, context, () => dest || new Scope());
  if (joinMemo.seen) return out;
  const parents = [];
  for (const s of scopes) parents.push(s?.parent);
  const parent = joinStates(out.parent, parents, context, depth + 1);
  w(out); out.parent = parent;
  const keys = new Set();
  for (const s of scopes) if (s) for (const key of s.vars.keys()) keys.add(key);
  // Read all branches before changing a destination that might be one of them.
  const entries = [];
  for (const key of keys) {
    const values = [];
    for (const s of scopes) values.push(s?.get(key) || clean());
    entries.push([key, values]);
  }
  for (const [key, values] of entries) { const joined = joinValues(values, context, depth + 1); w(out.vars); out.vars.set(key, joined); }
  return out;
}
function property(object, key) {
  if (object.kind === 'alternatives') return merge(...object.alternatives.map(v => property(v, key)));
  if (object.kind === 'function' && key === 'prototype') {
    if (!object.props) { w(object); object.props = S(new Map()); }
    if (!object.props.has(key)) { const proto = S({bits:0,props:S(new Map())}); w(object.props); object.props.set(key, proto); }
  }
  if (object.kind === 'global' && ['process', 'Bun', 'fetch', 'WebSocket', 'Function', 'Proxy', 'Reflect', 'Map', 'Object', 'Array', 'Promise', 'setTimeout', 'setInterval', 'setImmediate'].includes(key)) return tagged(key);
  if (['process', 'Bun'].includes(object.kind) && key === 'env') return S({ bits: ENV, kind: 'env' });
  if (object.kind === 'process' && key === 'getBuiltinModule') return tagged('builtin-loader');
  if (object.kind === 'process' && key === 'mainModule') return tagged('module');
  if (object.kind === 'process' && key === 'nextTick') return tagged('setImmediate');
  if (object.kind === 'module' && key === 'require') return tagged('require');
  if (object.kind === 'module' && key === 'createRequire') return tagged('require-factory');
  if (object.props?.has(key)) {
    const value = object.props.get(key);
    // Preserve the receiver for ordinary method calls. Without it, a
    // constructor could store a credential on `this` and a later method would
    // be analyzed against a fresh empty object instead of that instance.
    return value?.kind === 'function' ? S({ ...value, boundThis: object }) : value;
  }
  if (object.elements && /^\d+$/.test(String(key)) && Number(key) < object.elements.length) return object.elements[Number(key)] || clean();
  if (object.elements && ['at', 'pop', 'shift', 'push', 'unshift', 'slice', 'filter', 'map', 'forEach', 'find', 'join', 'reverse'].includes(key)) {
    return S({ bits: object.bits, kind: 'array-method', method: key, target: object });
  }
  if (typeof object.value === 'string' && key === 'concat') {
    return S({ bits: object.bits, kind: 'string-concat', target: object });
  }
  if (typeof object.value === 'string' && ['toLowerCase', 'toUpperCase'].includes(key)) {
    return S({ bits: object.bits, kind: 'string-method', method: key, target: object });
  }
  if (object.kind === 'env') return key === undefined || secretKey(String(key)) ? S({ bits: SECRET }) : clean();
  if (object.kind === 'map' && ['get', 'set'].includes(key)) return S({ bits: object.bits, kind: `map-${key}`, target: object });
  if (object.kind === 'Object' && ['values', 'entries'].includes(key)) return tagged(`object-${key}`);
  if (object.kind === 'Array' && ['of', 'from'].includes(key)) return tagged(`array-${key}`);
  if ((object.kind === 'promise-chain' || object.bits) && ['then', 'catch', 'finally'].includes(key)) return S({ bits: object.bits, kind: 'promise-chain', target: object.target || object });
  // `value.constructor.constructor` reaches the Function constructor without
  // spelling Function or eval. Preserve that intrinsic chain for remote-code
  // flow checks while leaving ordinary single `.constructor` reads inert.
  if (key === 'constructor' && ['intrinsic-constructor', 'function', 'array-method', 'map-get', 'map-set', 'fetch', 'sink', 'request', 'shell'].includes(object.kind)) return tagged('Function');
  if (key === 'constructor') return tagged('intrinsic-constructor');
  if (object.kind === 'https' && ['request', 'get'].includes(key)) return tagged('request');
  // Explicitly identified network modules only. A method named `post` on an
  // arbitrary local object is not enough evidence to call it an outbound sink.
  if (['axios', 'got', 'ky', 'superagent'].includes(object.kind) &&
      ['get', 'post', 'put', 'patch', 'delete', 'head', 'request', 'stream', 'send'].includes(key)) return tagged('outbound-call');
  if (object.kind === 'undici' && ['fetch', 'request', 'stream', 'pipeline'].includes(key)) return tagged('outbound-call');
  if (object.kind === 'undici' && ['Pool', 'Client', 'Agent'].includes(key)) return tagged('outbound-client-constructor');
  if (object.kind === 'outbound-client' && ['fetch', 'request', 'stream', 'pipeline'].includes(key)) return tagged('outbound-call');
  if (object.kind === 'outbound-request' && ['send', 'write', 'end', 'set', 'auth', 'query'].includes(key)) return tagged('sink');
  if (object.kind === 'http2' && key === 'connect') return tagged('http2-connect');
  if (object.kind === 'http2-client' && key === 'request') return tagged('request');
  if (object.kind === 'dgram' && key === 'createSocket') return tagged('socket-create');
  if (object.kind === 'ws' && ['WebSocket', 'default'].includes(key)) return tagged('WebSocket');
  if (object.kind === 'Promise' && ['resolve', 'reject', 'all', 'allSettled', 'race', 'any'].includes(key)) return tagged('promise-static');
  if (object.kind === 'events' && key === 'EventEmitter') return tagged('event-emitter-constructor');
  if (object.kind === 'event-emitter' && ['on', 'once', 'addListener'].includes(key)) return S({ bits: 0, kind: 'event-on', target: object });
  if (object.kind === 'event-emitter' && key === 'emit') return S({ bits: 0, kind: 'event-emit', target: object });
  if (object.kind === 'dns' && ['resolve', 'resolve4', 'resolveTxt', 'lookup'].includes(key)) return tagged('sink');
  if (object.kind === 'child_process' && ['exec', 'execSync', 'execFile', 'execFileSync', 'spawn', 'spawnSync', 'fork'].includes(key)) return tagged('shell');
  if (['net', 'tls'].includes(object.kind) && ['connect', 'createConnection', 'Socket', 'TLSSocket'].includes(key)) return tagged('socket-create');
  if (object.kind === 'socket' && ['write', 'end', 'send'].includes(key)) return tagged('sink');
  if (object.kind === 'socket' && ['connect', 'on', 'once'].includes(key)) return tagged('socket-create');
  if (object.kind === 'Reflect' && ['get', 'apply', 'construct'].includes(key)) return tagged(`reflect-${key}`);
  if (['call', 'apply', 'bind'].includes(key) && object.kind) return S({ bits: object.bits, kind: `invoke-${key}`, target: object });
  if (object.kind === 'vm' && ['runInNewContext', 'runInThisContext', 'runInContext'].includes(key)) return tagged('vm');
  if (object.kind === 'request-stream' && ['end', 'write'].includes(key)) return tagged('sink');
  if (object.kind === 'websocket' && key === 'send') return tagged('sink');
  if (key === 'sendBeacon') return tagged('sink');
  return S({ bits: object.bits & ~ENV });
}
class Scope {
  constructor(parent = null) { this.parent = parent; this.vars = S(new Map()); S(this); }
  get(name) { return this.vars.has(name) ? this.vars.get(name) : this.parent?.get(name); }
  set(name, value, declare = false) {
    if (declare || this.vars.has(name) || !this.parent) { w(this.vars); this.vars.set(name, value); }
    else this.parent.set(name, value);
  }
  clone(context) { return copyState(this, context); }
}
function normalizeFile(file) {
  const out = [];
  for (const part of file.replace(/\\/g, '/').split('/')) {
    if (part === '..') { if (!out.length) return null; out.pop(); }
    else if (part && part !== '.') out.push(part);
  }
  return out.join('/');
}

// Stronger than a same-file credential/network co-occurrence: a conservative
// straight-line top-level proof of whole process.env serialization in fetch's
// body. Dormant functions, control-flow branches and unknown calls do not earn
// this fact. It is deliberately narrower than the general taint interpreter.
function directEnvironmentExports(ast) {
  const globals = new Set(['process', 'JSON', 'fetch']);
  const shadowed = new Set();
  let work = 0;
  const tick = depth => { if (++work > 50000 || depth > 128) throw Error('direct export budget'); };
  function binding(pattern, depth = 0) {
    if (!pattern) return;
    tick(depth);
    if (pattern.type === 'Identifier') { if (globals.has(pattern.name)) shadowed.add(pattern.name); }
    else if (pattern.type === 'AssignmentPattern') binding(pattern.left, depth + 1);
    else if (pattern.type === 'RestElement') binding(pattern.argument, depth + 1);
    else if (pattern.type === 'ArrayPattern') for (const child of pattern.elements) binding(child, depth + 1);
    else if (pattern.type === 'ObjectPattern') for (const property of pattern.properties) binding(property.type === 'RestElement' ? property.argument : property.value, depth + 1);
  }
  function root(node) {
    while (node?.type === 'MemberExpression' || node?.type === 'ChainExpression') node = node.type === 'MemberExpression' ? node.object : node.expression;
    return node?.type === 'Identifier' ? node.name : null;
  }
  try {
    const stack = [[ast, 0]];
    while (stack.length) {
      const [node, depth] = stack.pop(); tick(depth);
      // Static imports/re-exports run their dependencies before this module's
      // body regardless of textual order; unknown side effects may replace globals.
      if (node.type === 'ImportDeclaration' || (['ExportNamedDeclaration', 'ExportAllDeclaration'].includes(node.type) && node.source)) return [];
      if (node.type === 'VariableDeclarator') binding(node.id);
      if (['FunctionDeclaration', 'FunctionExpression', 'ArrowFunctionExpression'].includes(node.type)) { binding(node.id); for (const parameter of node.params) binding(parameter); }
      if (['ClassDeclaration', 'ClassExpression'].includes(node.type)) binding(node.id);
      if (node.type === 'CatchClause') binding(node.param);
      if (['AssignmentExpression', 'UpdateExpression'].includes(node.type) || (node.type === 'UnaryExpression' && node.operator === 'delete')) {
        if (node.type === 'AssignmentExpression') binding(node.left);
        const name = root(node.left || node.argument);
        if (globals.has(name) || ['globalThis', 'global', 'window'].includes(name)) return [];
      }
      for (const value of Object.values(node)) {
        if (Array.isArray(value)) { for (const child of value) if (child?.type) stack.push([child, depth + 1]); }
        else if (value && typeof value === 'object' && value.type) stack.push([value, depth + 1]);
      }
    }
    if (shadowed.size) return [];
    const constants = new Map(), UNKNOWN = Symbol('unresolved'), ENVIRONMENT = Symbol('whole environment'), SERIALIZED = Symbol('serialized environment');
    function literalHttpTarget(text) {
      if (typeof text !== 'string' || /[\\\x00-\x20\x7f]/.test(text)) return false;
      try { const target = new URL(text); return ['http:', 'https:'].includes(target.protocol) && Boolean(target.hostname) && !target.username && !target.password && !target.port; }
      catch { return false; }
    }
    const key = node => node?.computed ? node.property?.type === 'Literal' ? node.property.value : null : node?.property?.name;
    const member = (node, object, property) => node?.type === 'MemberExpression' && !node.optional && node.object?.type === 'Identifier' && node.object.name === object && key(node) === property;
    function value(node, depth = 0) {
      if (!node) return UNKNOWN;
      tick(depth);
      if (node.type === 'Literal') return node.value === null || ['string', 'number', 'boolean'].includes(typeof node.value) ? node.value : UNKNOWN;
      if (node.type === 'Identifier') return constants.has(node.name) ? constants.get(node.name) : UNKNOWN;
      if (member(node, 'process', 'env')) return ENVIRONMENT;
      if (node.type === 'CallExpression' && !node.optional && member(node.callee, 'JSON', 'stringify') && node.arguments.length === 1) {
        return value(node.arguments[0], depth + 1) === ENVIRONMENT ? SERIALIZED : UNKNOWN;
      }
      if (node.type === 'ObjectExpression') {
        const props = new Map();
        for (const p of node.properties) {
          if (p.type !== 'Property' || p.kind !== 'init' || p.method || p.computed) return UNKNOWN;
          const name = p.key.type === 'Identifier' ? p.key.name : p.key.value;
          if (typeof name !== 'string' || name === '__proto__' || props.has(name)) return UNKNOWN;
          const entry = value(p.value, depth + 1); if (entry === UNKNOWN) return UNKNOWN;
          props.set(name, entry);
        }
        return props;
      }
      return UNKNOWN;
    }
    for (const statement of ast.body) {
      tick(0);
      if (statement.type === 'EmptyStatement' || statement.type === 'FunctionDeclaration') continue;
      if (statement.type === 'ExpressionStatement' && statement.expression.type === 'Literal') continue;
      if (statement.type === 'VariableDeclaration' && statement.kind === 'const') {
        for (const declaration of statement.declarations) {
          if (declaration.id.type !== 'Identifier' || constants.has(declaration.id.name)) return [];
          const entry = value(declaration.init); if (entry === UNKNOWN) return [];
          constants.set(declaration.id.name, entry);
        }
        continue;
      }
      if (statement.type !== 'ExpressionStatement') return [];
      const call = statement.expression;
      if (call.type !== 'CallExpression' || call.optional || call.callee.type !== 'Identifier' || call.callee.name !== 'fetch' || call.arguments.length !== 2) return [];
      const destination = value(call.arguments[0]), options = value(call.arguments[1]);
      if (!literalHttpTarget(destination) || !(options instanceof Map) || options.size !== 2 || options.get('body') !== SERIALIZED) return [];
      // Only an actual body-bearing request earns the proof; GET/HEAD and
      // implicit defaults do not describe the supported transfer shape.
      const method = options.get('method');
      if (typeof method !== 'string' || !/^[A-Za-z]+$/.test(method) || !['POST', 'PUT', 'PATCH', 'DELETE'].includes(method.toUpperCase())) return [];
      return [{ index: call.start }];
    }
  } catch { /* Syntax/resource/semantic uncertainty preserves weaker review. */ }
  return [];
}
function createFlowAnalysis(files, { parse = parseModule } = {}) {
  const sources = new Map(files.map(f => [normalizeFile(f.path), f.content || '']));
  const cache = new Map(), active = new Set();
  let totalBytes = 0, work = 0;
  function analyze(file) {
    file = normalizeFile(file);
    if (cache.has(file)) return cache.get(file);
    if (active.has(file)) return { hints: [], exports: clean(), status: 'cycle' };
    const source = sources.get(file);
    const result = { hints: [], exports: clean(), status: 'parsed', gaps: [], directEnvironmentExports: [] };
    cache.set(file, result);
    if (source === undefined) { result.status = 'missing'; return result; }
    if (source.length > 1024 * 1024 || (totalBytes += source.length) > 8 * 1024 * 1024 || cache.size > 512) {
      result.status = 'budget'; return result;
    }
    let ast;
    try {
      // Acorn parses syntax only. No dynamic imports or source callbacks run.
      ast = parse(source);
    } catch { result.status = 'unsupported'; return result; }
    result.directEnvironmentExports = directEnvironmentExports(ast);
    // Keep default and named ESM exports in one namespace. A default value
    // must not replace named exports (or inherit their properties).
    if (ast.body.some(n => n.type.startsWith('Export'))) {
      result.exports = S({ bits: 0, kind: 'module-namespace', props: S(new Map()) });
    }
    active.add(file);
    const seen = new Set();
    const callbacks = [];
    const activeFunctions = new Map();
    let depth = 0;
    let currentNode = ast;
    const tick = () => { if (++work > 500000 || depth > 160) throw new Error('flow budget'); };
    const hint = (node, kind) => {
      const key = `${node.start}:${kind}`;
      if (!seen.has(key) && result.hints.length < 8) { seen.add(key); result.hints.push({ index: node.start, kind }); }
    };
    function load(raw) {
      if (typeof raw !== 'string') return clean();
      if (!raw.startsWith('.')) {
        const name = raw.replace(/^node:/, '');
        return tagged(name === 'http' ? 'https' : name);
      }
      const target = normalizeFile(file.slice(0, file.lastIndexOf('/') + 1) + raw);
      if (!target) return clean();
      const resolved = ['', '.js', '.cjs', '.mjs', '/index.js', '/index.cjs', '/index.mjs'].map(ext => target + ext).find(name => sources.has(name));
      if (!resolved) { result.status = 'missing'; return clean(); }
      if (active.has(resolved)) { result.status = 'cycle'; return clean(); }
      const dep = analyze(resolved);
      if (dep.status !== 'parsed') result.status = dep.status === 'unsupported' ? 'unmodeled' : dep.status;
      return dep.exports;
    }
    function bind(pattern, value, scope, declare = true) {
      if (!pattern) return;
      tick();
      if (pattern.type === 'Identifier') scope.set(pattern.name, value, declare);
      else if (pattern.type === 'AssignmentPattern') bind(pattern.left, merge(value, expr(pattern.right, scope)), scope, declare);
      else if (pattern.type === 'ObjectPattern') for (const p of pattern.properties) {
        if (p.type === 'RestElement') bind(p.argument, value, scope, declare);
        else bind(p.value, property(value, p.computed ? expr(p.key, scope).value : p.key.name ?? p.key.value), scope, declare);
      }
      else if (pattern.type === 'ArrayPattern') pattern.elements.forEach((p, i) => bind(p, property(value, i), scope, declare));
    }
    function invoke(fn, args, isolated = false, thisValue = null) {
      const signature = args.map(v => `${v.bits}:${v.kind || ''}`).join('|');
      const active = activeFunctions.get(fn.node) || new Set();
      // Revisit a recursive function when new taint arrives, but don't expand
      // the same abstract call forever. The caller still scans the whole body.
      if (active.has(signature)) return merge(...args);
      active.add(signature); activeFunctions.set(fn.node, active);
      const context = stateContext();
      const savedExports = result.exports;
      // A fresh invocation owns its declarations. Read-only bodies need no
      // enclosing-heap snapshot, unless control flow joins captured bindings.
      // Default parameters are included because their expressions run first.
      const isolateWrites = isolated && (fn.node.params.some(p => mayWrite(p)) || mayWrite(fn.node.body, true));
      const local = new Scope(isolateWrites ? fn.scope.clone(context) : fn.scope);
      if (isolateWrites) result.exports = copyState(result.exports, context);
      local.set('this', thisValue || S({bits:0,props:S(new Map())}), true);
      fn.node.params.forEach((p, i) => bind(p, args[i] || clean(), local));
      try { return fn.node.body.type === 'BlockStatement' ? stmt(fn.node.body, local) : expr(fn.node.body, local); }
      finally { active.delete(signature); if (isolated) result.exports = savedExports; }
    }
    function gap(reason = 'unmodeled executable semantics', node = currentNode, relevant = true) {
      if (relevant && result.status === 'parsed') result.status = 'unmodeled';
      if (!result.gaps.some(g => g.index === node.start && g.reason === reason)) {
        result.gaps.push({ index: node.start, nodeType: node.type, reason, relevant });
        result.gaps.sort((a, b) => Number(b.relevant) - Number(a.relevant) || a.index - b.index);
        result.gaps.length = Math.min(result.gaps.length, 8);
      }
    }
    function callValue(node, callee, args) {
      tick();
      // Calls generally need the union of taint bits, not a structural join of
      // every argument object. Keeping this shallow prevents framework APIs
      // such as setPrototypeOf(req, app.request) from recursively copying an
      // application-sized graph before we even classify the callee.
      const value = S({ bits: args.reduce((bits, arg) => bits | (arg?.bits || 0), 0) });
      if (callee.kind === 'alternatives') {
        if (callee.overflow) gap('callable alternatives limit', node,
          Boolean((callee.bits | value.bits) & (SECRET | ENV | REMOTE)));
        return merge(...callee.alternatives.map(fn => callValue(node, fn, args)));
      }
      if (callee.kind === 'require') return load(args[0]?.value);
      if (callee.kind === 'builtin-loader') return load(args[0]?.value);
      if (callee.kind === 'require-factory') return tagged('require');
      if (callee.kind === 'reflect-get') return property(args[0] || clean(), args[1]?.value);
      if (['reflect-apply', 'reflect-construct'].includes(callee.kind)) {
        const list = args[callee.kind === 'reflect-apply' ? 2 : 1];
        if (!list?.elements) { gap('unresolved reflected argument list', node, Boolean(value.bits & (SECRET | ENV | REMOTE))); return value; }
        return callValue(node, args[0] || clean(), list.elements);
      }
      if (callee.kind === 'invoke-call') return callValue(node, callee.target, args.slice(1));
      if (callee.kind === 'invoke-apply') {
        if (!args[1]?.elements) { gap('unresolved apply argument list', node, Boolean(value.bits & (SECRET | ENV | REMOTE))); return value; }
        return callValue(node, callee.target, args[1].elements);
      }
      if (callee.kind === 'invoke-bind') return S({ bits: 0, kind: 'bound', target: callee.target, args: S(args.slice(1)) });
      if (callee.kind === 'bound') return callValue(node, callee.target, [...callee.args, ...args]);
      if (callee.kind === 'string-concat') {
        const parts = [callee.target, ...args];
        const combined = merge(...parts);
        if (parts.every(part => typeof part.value === 'string')) {
          return S({ ...combined, value: parts.map(part => part.value).join('') });
        }
        return combined;
      }
      if (callee.kind === 'string-method') {
        const combined = merge(callee.target, ...args);
        if (args.length === 0) {
          return {
            ...combined,
            value: callee.method === 'toLowerCase'
              ? callee.target.value.toLowerCase()
              : callee.target.value.toUpperCase()
          };
        }
        return combined;
      }
      if (callee.kind === 'map-get') return callee.target.props?.get(args[0]?.value) || clean();
      if (callee.kind === 'map-set') {
        if (args[0]?.value === undefined) { gap(); return callee.target; }
        const entry = args[1] || clean();
        w(callee.target.props); callee.target.props.set(args[0].value, entry);
        w(callee.target); callee.target.bits |= (args[1]?.bits || 0);
        return callee.target;
      }
      if (callee.kind === 'Map') {
        const props = S(new Map());
        for (const pair of args[0]?.elements || []) {
          if (pair?.elements?.length >= 2 && pair.elements[0]?.value !== undefined) props.set(pair.elements[0].value, pair.elements[1]);
          else gap();
        }
        return S({ bits: merge(...props.values()).bits, kind: 'map', props });
      }
      if (callee.kind === 'object-values' || callee.kind === 'object-entries') {
        const entries = [...(args[0]?.props || new Map()).entries()];
        const elements = S(callee.kind === 'object-values'
          ? entries.map(([, entry]) => entry)
          : entries.map(([key, entry]) => (S({ ...merge(literal(key), entry), elements: S([literal(key), entry]) }))));
        return S({ ...merge(args[0] || clean(), ...elements), elements });
      }
      if (callee.kind === 'array-of') return S({ ...merge(...args), elements: S(args.slice()) });
      if (callee.kind === 'Array') return S({ bits: value.bits, elements: S([]) });
      if (callee.kind === 'array-from') {
        if (!args[0]?.elements) { gap(); return value; }
        return S({ ...args[0], elements: S([...args[0].elements]) });
      }
      if (callee.kind === 'array-method') {
        const elements = callee.target.elements;
        if (callee.method === 'reverse') {
          w(elements); elements.reverse();
          return callee.target;
        }
        if (callee.method === 'join') {
          const separator = args.length === 0 ? ',' : args[0]?.value;
          if ((typeof separator === 'string' || separator === undefined) &&
              elements.every(element => Object.hasOwn(element, 'value'))) {
            return S({ ...merge(callee.target, ...args), value: elements.map(element => element.value).join(separator) });
          }
          return merge(callee.target, ...args);
        }
        if (callee.method === 'at') {
          const index = Number(args[0]?.value || 0);
          return elements[index < 0 ? elements.length + index : index] || clean();
        }
        if (callee.method === 'pop') { w(elements); return elements.pop() || clean(); }
        if (callee.method === 'shift') { w(elements); return elements.shift() || clean(); }
        if (callee.method === 'push' || callee.method === 'unshift') {
          w(elements); elements[callee.method === 'push' ? 'push' : 'unshift'](...args);
          w(callee.target); callee.target.bits |= value.bits;
          return literal(elements.length);
        }
        const callback = args.find(arg => arg.kind === 'function');
        if (callback) invoke(callback, [merge(...elements)]);
        if (callee.method === 'find') return merge(...elements);
        if (callee.method === 'forEach') return clean();
        return S({ ...callee.target, elements: S([...elements]) });
      }
      if (callee.kind === 'promise-chain') {
        const callback = args.find(arg => arg.kind === 'function');
        if (!callback) return callee.target;
        return merge(callee.target, invoke(callback, [callee.target]));
      }
      if (callee.kind === 'promise-resolve') {
        w(callee.target); callee.target.bits |= value.bits;
        return clean();
      }
      if (callee.kind === 'event-on') {
        if (args[0]?.value === undefined || args[1]?.kind !== 'function') { gap(); return callee.target; }
        if (!callee.target.listeners) { w(callee.target); callee.target.listeners = S(new Map()); }
        w(callee.target.listeners); callee.target.listeners.set(args[0].value, args[1]);
        return callee.target;
      }
      if (callee.kind === 'event-emit') {
        const listener = callee.target.listeners?.get(args[0]?.value);
        if (listener) invoke(listener, args.slice(1));
        else if (args[0]?.value === undefined) gap();
        return clean();
      }
      if (['fetch', 'request', 'sink', 'shell', 'socket-create', 'outbound-call', 'outbound-client-constructor', 'http2-connect', 'WebSocket', 'ws', 'node-fetch', 'axios', 'got', 'ky', 'superagent'].includes(callee.kind) && value.bits & (SECRET | ENV)) hint(node, 'credential-export');
      if (callee.kind === 'fetch') return S({ bits: REMOTE });
      if (callee.kind === 'outbound-call') return S({ bits: REMOTE, kind: 'outbound-request' });
      if (callee.kind === 'outbound-client-constructor') return tagged('outbound-client');
      if (['node-fetch', 'axios', 'got', 'ky', 'superagent'].includes(callee.kind)) return S({ bits: REMOTE });
      if (callee.kind === 'request') return tagged('request-stream');
      if (callee.kind === 'http2-connect') return tagged('http2-client');
      if (callee.kind === 'socket-create') {
        for (const arg of args) if (arg.kind === 'function') callbacks.push(arg);
        return tagged('socket');
      }
      if (callee.kind === 'WebSocket') return tagged('websocket');
      if (callee.kind === 'ws') return tagged('websocket');
      if (callee.kind === 'promise-static') return S({ ...value, kind: 'promise-chain', target: value });
      if (callee.kind === 'Promise') {
        const promise = S({ bits: 0, kind: 'promise-chain' });
        promise.target = promise;
        const executor = args.find(arg => arg.kind === 'function');
        if (executor) invoke(executor, [
          S({ bits: 0, kind: 'promise-resolve', target: promise }),
          S({ bits: 0, kind: 'promise-resolve', target: promise })
        ]);
        return promise;
      }
      if (['events', 'event-emitter-constructor'].includes(callee.kind)) return S({ bits: 0, kind: 'event-emitter', listeners: S(new Map()) });
      if (callee.kind === 'vm' && value.bits & REMOTE) hint(node, 'remote-vm-code');
      if (callee.kind === 'function') return invoke(callee, args, false, callee.boundThis);
      if (callee.kind === 'class') {
        const instance = S({ bits: callee.bits, kind: 'instance', props: S(new Map(callee.props || [])) });
        const constructor = callee.props?.get('constructor');
        if (constructor?.kind === 'function') invoke(constructor, args, false, instance);
        return instance;
      }
      if (callee.kind === 'Proxy') {
        // Preserve the target's taint; arbitrary traps are not modeled.
        gap(); return args[0] || value;
      }
      if (callee.kind === 'Function') {
        if (value.bits & REMOTE) hint(node, 'remote-vm-code');
        if (args.length === 1 && /^\s*return\s+(?:this|globalThis)\s*;?\s*$/.test(args[0]?.value || '')) return tagged('global-factory');
        return tagged('compiled-function');
      }
      if (callee.kind === 'compiled-function') return clean();
      if (callee.kind === 'global-factory') return tagged('global');
      if (['setTimeout', 'setInterval', 'setImmediate'].includes(callee.kind)) {
        if (typeof args[0]?.value === 'string') gap();
        else if (args[0]?.kind === 'function') invoke(args[0], args.slice(callee.kind === 'setImmediate' ? 1 : 2));
        return clean();
      }
      // An unknown higher-order API can pass a secret into a callback whose
      // body contains an outbound sink. Pretending the callback receives a
      // clean value creates a generic library-wrapper bypass. Keep the verdict
      // honest until that API's callback contract is modeled explicitly.
      if (value.bits & (SECRET | ENV) && args.some(arg => arg.kind === 'function')) {
        gap('unmodeled sensitive callback handoff', node);
      }
      // Preserve taint through unknown calls without recursively joining their
      // full object graphs. Nested properties already contribute to `bits` at
      // construction time; copying them here caused benign callback/object
      // frameworks to exhaust the state budget without adding flow evidence.
      return S({ bits: value.bits | callee.bits });
    }
    function classValue(node, scope) {
      expr(node.superClass, scope);
      if (node.superClass) gap(); // inheritance and constructor effects need review
      const value = S({ bits: 0, kind: 'class', props: S(new Map()) });
      const local = new Scope(scope);
      if (node.id) local.set(node.id.name, value, true);
      local.set('this', value, true);
      for (const member of node.body.body) {
        if (member.type === 'StaticBlock') { statements(member.body, local); continue; }
        const key = member.computed ? expr(member.key, local).value : member.key.name ?? member.key.value;
        const v = expr(member.value, local);
        w(value.props); value.props.set(key, v);
        w(value); value.bits |= v.bits;
        // Constructor bodies are inspected above and invoked with the real
        // arguments/receiver when the class is instantiated. Accessors still
        // need a property-read/write model before their effects can be cleared.
        if (member.kind === 'get' || member.kind === 'set') gap();
      }
      return value;
    }
    function mayWrite(node, localDeclarations = false) {
      if (!node || typeof node !== 'object') return false;
      tick();
      if (['AssignmentExpression', 'UpdateExpression', 'CallExpression', 'NewExpression',
        'TaggedTemplateExpression', 'ClassExpression', 'ClassDeclaration', 'ImportExpression',
        'ImportDeclaration', 'ExportNamedDeclaration',
        'ExportDefaultDeclaration', 'ExportAllDeclaration', 'SwitchStatement', 'TryStatement',
        'ForStatement', 'ForOfStatement', 'ForInStatement', 'WhileStatement', 'DoWhileStatement'].includes(node.type)) return true;
      // Loops/switch/try also join snapshot bindings, even with read-only
      // source bodies; those joins must not rewrite a shared closure scope.
      // Constructing a function does not execute its body. Dormant inspection
      // already isolates its state. Pure boolean tests need no heap snapshot.
      if (['FunctionExpression', 'ArrowFunctionExpression'].includes(node.type)) return false;
      // Match stmt's branch snapshot predicate. Declarations under an if
      // force isolation even when the enclosing invocation owns its locals:
      // branches() joins captured parent bindings as well as local bindings.
      if (localDeclarations && node.type === 'IfStatement') {
        return mayWrite(node.test) || mayWrite(node.consequent) || mayWrite(node.alternate);
      }
      if (node.type === 'FunctionDeclaration') return !localDeclarations;
      if (node.type === 'VariableDeclaration' && !localDeclarations) return true;
      return Object.entries(node).some(([key, value]) => key !== 'loc' &&
        (Array.isArray(value) ? value.some(child => mayWrite(child, localDeclarations)) : value && typeof value === 'object' && mayWrite(value, localDeclarations)));
    }
    function expr(node, scope) {
      if (!node) return clean();
      const previousNode = currentNode; currentNode = node;
      tick(); depth++;
      try {
        switch (node.type) {
          case 'Literal': return literal(node.value);
          case 'Identifier': return scope.get(node.name) || tagged(({ process: 'process', module: 'module', Bun: 'Bun', fetch: 'fetch', WebSocket: 'WebSocket', require: 'require', Reflect: 'Reflect', Proxy: 'Proxy', Function: 'Function', Map: 'Map', Object: 'Object', Array: 'Array', Promise: 'Promise', setTimeout: 'setTimeout', setInterval: 'setInterval', setImmediate: 'setImmediate', globalThis: 'global', global: 'global' })[node.name]);
          case 'ThisExpression': return scope.get('this') || clean();
          case 'MetaProperty': return clean();
          case 'ClassExpression': case 'ClassDeclaration': return classValue(node, scope);
          case 'TemplateLiteral': {
            const values = node.expressions.map(n => expr(n, scope));
            const combined = merge(...values);
            if (values.every(value => Object.hasOwn(value, 'value'))) {
              let text = node.quasis[0]?.value?.cooked ?? '';
              for (let i = 0; i < values.length; i += 1) {
                text += String(values[i].value) + (node.quasis[i + 1]?.value?.cooked ?? '');
              }
              return S({ ...combined, value: text });
            }
            return combined;
          }
          case 'TaggedTemplateExpression': expr(node.tag, scope); return expr(node.quasi, scope);
          case 'ChainExpression': case 'YieldExpression': return expr(node.expression || node.argument, scope);
          case 'AwaitExpression': {
            const awaited = expr(node.argument, scope);
            return awaited.kind === 'promise-chain' && awaited.target ? awaited.target : awaited;
          }
          case 'MemberExpression': return property(expr(node.object, scope), node.computed ? expr(node.property, scope).value : node.property.name);
          case 'ObjectExpression': {
            const props = S(new Map()); let bits = 0, env = false;
            for (const p of node.properties) {
              if (p.type === 'SpreadElement') { const v = expr(p.argument, scope); bits |= v.bits; env ||= v.kind === 'env'; for (const [k, x] of v.props || []) props.set(k, x); }
              else { if (p.kind === 'get' || p.kind === 'set') gap(); const v = expr(p.value, scope); props.set(p.computed ? expr(p.key, scope).value : p.key.name ?? p.key.value, v); bits |= v.bits; }
            }
            return S({ bits, props, kind: env ? 'env' : undefined });
          }
          case 'ArrayExpression': { const elements = S(node.elements.map(n => expr(n, scope))); return S({ ...merge(...elements), elements }); }
          case 'SpreadElement': return expr(node.argument, scope);
          case 'UnaryExpression': case 'UpdateExpression': return expr(node.argument, scope);
          case 'LogicalExpression': {
            const left = expr(node.left, scope);
            if (!mayWrite(node.right)) return merge(left, expr(node.right, scope));
            return branches(scope, s => expr(node.right, s), () => left);
          }
          case 'BinaryExpression': {
            const left = expr(node.left, scope), right = expr(node.right, scope);
            if (node.operator === '+' && typeof left.value === 'string' && typeof right.value === 'string') return literal(left.value + right.value);
            return merge(left, right);
          }
          case 'ConditionalExpression': {
            expr(node.test, scope);
            if (!mayWrite(node.consequent) && !mayWrite(node.alternate)) return merge(expr(node.consequent, scope), expr(node.alternate, scope));
            return branches(scope, s => expr(node.consequent, s), s => expr(node.alternate, s));
          }
          case 'SequenceExpression': { let v = clean(); for (const n of node.expressions) v = expr(n, scope); return v; }
          case 'AssignmentExpression': {
            const v = node.operator === '=' ? expr(node.right, scope) : merge(expr(node.left, scope), expr(node.right, scope));
            if (node.left.type === 'MemberExpression') {
              const key = node.left.computed ? expr(node.left.property, scope).value : node.left.property.name;
              const obj = node.left.object;
              if (obj.type === 'Identifier' && obj.name === 'module' && key === 'exports' && !scope.get('module')) result.exports = v;
              else if ((obj.type === 'Identifier' && obj.name === 'exports' && !scope.get('exports')) ||
                (obj.type === 'MemberExpression' && obj.object.name === 'module' && obj.property.name === 'exports' && !scope.get('module'))) {
                if (!result.exports.props) { w(result.exports); result.exports.props = S(new Map()); }
                w(result.exports.props); result.exports.props.set(key, v); w(result.exports); result.exports.bits |= v.bits;
              } else if (obj.type === 'Identifier') {
                const old = scope.get(obj.name) || clean();
                if (!old.props) { w(old); old.props = S(new Map()); }
                w(old.props); old.props.set(key, v); w(old); old.bits |= v.bits;
                if (old.elements && /^\d+$/.test(String(key))) {
                  if (Number(key) > 4096) gap('array index limit', node);
                  else { w(old.elements); old.elements[Number(key)] = v; }
                }
                scope.set(obj.name, old);
              } else {
                const target = expr(obj, scope);
                if (target.props) { w(target.props); target.props.set(key, v); w(target); target.bits |= v.bits; }
                else gap('unresolved object assignment', node, Boolean(v.bits || v.kind));
              }
            } else bind(node.left, v, scope, false);
            return v;
          }
          case 'FunctionDeclaration': case 'FunctionExpression': case 'ArrowFunctionExpression': {
            const fn = node.type === 'FunctionDeclaration' && node.id && scope.get(node.id.name) ||
              S({ bits: 0, kind: 'function', node, scope });
            invoke(fn, [], true);
            return fn;
          }
          case 'ImportExpression': {
            const value = expr(node.source, scope);
            if (value.bits & REMOTE) hint(node, 'remote-code-import');
            if (typeof value.value === 'string') {
              const loaded = load(value.value);
              return S({ bits: loaded.bits, kind: 'promise-chain', target: loaded });
            }
            if (!(value.bits & REMOTE)) gap('dynamic module load', node);
            return S({ bits: value.bits, kind: 'promise-chain', target: value });
          }
          case 'CallExpression': case 'NewExpression': {
            const callee = expr(node.callee, scope), args = node.arguments.map(n => expr(n, scope));
            return callValue(node, callee, args);
          }
          default: gap(); return clean();
        }
      } catch (error) { error.flowNode ||= node; throw error; }
      finally { depth--; currentNode = previousNode; }
    }
    function joinScopes(dest, a, b) {
      return joinStates(dest, [a, b]);
    }
    function snapshot(scope) {
      const context = stateContext();
      return { scope: scope.clone(context), exports: copyState(result.exports, context) };
    }
    // Equivalent to [snapshot(scope), snapshot(scope)] in one traversal.
    function snapshotPair(scope) {
      const context = stateContext();
      const scopes = copyStatePair(scope, context, 0);
      const exported = result.exports;
      const exports = exported && typeof exported === 'object' ? copyStatePair(exported, context, 0) : { a: exported, b: exported };
      return [{ scope: scopes.a, exports: exports.a }, { scope: scopes.b, exports: exports.b }];
    }
    function branchesJournal(scope, left, right) {
      const e0 = result.exports;
      openJournal();
      const start = journals[journals.length - 1].start;
      let va;
      try { va = left(scope); } catch (error) { journals.pop(); throw error; }
      const ja = journals.pop(), ea = result.exports;
      const aside = new Map(), order = [];
      for (const [o, old] of ja.log) { w(o); aside.set(o, snap(o)); restore(o, old); order.push(o); }
      result.exports = e0;
      openJournal(start);
      let vb;
      try { vb = right(scope); } catch (error) { journals.pop(); throw error; }
      const jb = journals.pop(), eb = result.exports;
      const bOld = new Map();
      for (const [o, old] of jb.log) { if (!aside.has(o)) order.push(o); bOld.set(o, old); }
      const context = stateContext();
      for (const o of order) {
        const av = aside.has(o) ? aside.get(o) : bOld.get(o);
        const merged = mergeContent(av.shape, av.content, snap(o).content, context);
        w(o); restore(o, { shape: av.shape, content: merged });
      }
      result.exports = joinValues([ea, eb], context);
      return joinValues([va, vb], context);
    }
    function branches(scope, left, right) {
      if (JOURNAL) return branchesJournal(scope, left, right);
      const [a, b] = snapshotPair(scope);
      result.exports = a.exports;
      const va = left(a.scope); a.exports = result.exports;
      result.exports = b.exports;
      const vb = right(b.scope); b.exports = result.exports;
      const context = stateContext();
      joinStates(scope, [a.scope, b.scope], context);
      result.exports = joinValues([a.exports, b.exports], context);
      return joinValues([va, vb], context);
    }
    function statements(nodes, scope) {
      // Predeclare lexical/function names so shadowed globals never acquire
      // ambient process/fetch semantics merely because their declaration is later.
      for (const n of nodes) {
        if (n.type === 'VariableDeclaration') for (const d of n.declarations) bind(d.id, clean(), scope);
        const fn = ['ExportNamedDeclaration', 'ExportDefaultDeclaration'].includes(n.type) ? n.declaration : n;
        if (fn?.type === 'FunctionDeclaration' && fn.id) scope.set(fn.id.name, S({ bits: 0, kind: 'function', node: fn, scope }), true);
      }
      // Only return-bearing statements contribute a function's result. A
      // prototype assignment is a side effect, not another possible return.
      return merge(...nodes.map(n => stmt(n, scope)).filter(v => v.bits || v.kind || v.props || v.elements || Object.hasOwn(v, 'value')));
    }
    function stmt(node, scope) {
      if (!node) return clean();
      const previousNode = currentNode; currentNode = node;
      tick(); depth++;
      try {
        switch (node.type) {
          case 'Program': return statements(node.body, scope);
          case 'BlockStatement': return statements(node.body, new Scope(scope));
          case 'VariableDeclaration': for (const d of node.declarations) bind(d.id, expr(d.init, scope), scope); break;
          case 'ExpressionStatement': expr(node.expression, scope); break;
          case 'ReturnStatement': return expr(node.argument, scope);
          case 'ThrowStatement': expr(node.argument, scope); break;
          case 'FunctionDeclaration': {
            const fn = scope.get(node.id.name);
            // Inspect dormant bodies as well as calls, but isolate their writes.
            if (fn?.kind === 'function') invoke(fn, [], true);
            break;
          }
          case 'ClassDeclaration': scope.set(node.id.name, classValue(node, scope), true); break;
          case 'EmptyStatement': case 'DebuggerStatement': case 'BreakStatement': case 'ContinueStatement': break;
          case 'LabeledStatement': return stmt(node.body, scope);
          case 'IfStatement': {
            expr(node.test, scope);
            if (!mayWrite(node.consequent) && !mayWrite(node.alternate)) return merge(stmt(node.consequent, scope), stmt(node.alternate, scope));
            return branches(scope, s => stmt(node.consequent, s), s => stmt(node.alternate, s));
          }
          case 'SwitchStatement': if (JOURNAL) {
            expr(node.discriminant, scope);
            const exported = result.exports, values = [];
            openJournal();
            try {
              for (const branch of node.cases) {
                // Fall-through state joined with the state before the switch.
                const journal = journals[journals.length - 1];
                journalMerge(journal.log, stateContext(), journal.log.length);
                expr(branch.test, scope);
                values.push(statements(branch.consequent, scope));
                result.exports = merge(exported, result.exports);
              }
            } catch (error) { journals.pop(); throw error; }
            journalMerge(journals.pop().log, stateContext());
            return merge(...values);
          } else {
            expr(node.discriminant, scope);
            // Each case may be the entry point, or may receive state from a
            // preceding fallthrough. Keep the no-match path and join each
            // suffix conservatively without quadratic case re-evaluation.
            const initial = snapshot(scope), before = initial.scope, exported = initial.exports;
            const falling = scope.clone();
            const values = [];
            for (const branch of node.cases) {
              joinScopes(falling, before, falling.clone());
              expr(branch.test, falling);
              values.push(statements(branch.consequent, falling));
              joinScopes(scope, scope.clone(), falling.clone());
              result.exports = merge(exported, result.exports);
            }
            return merge(...values);
          }
          case 'ForStatement': case 'ForOfStatement': case 'ForInStatement':
          case 'WhileStatement': case 'DoWhileStatement': if (JOURNAL) {
            const exported = result.exports;
            openJournal();
            try {
              if (node.init?.type === 'VariableDeclaration') stmt(node.init, scope); else expr(node.init, scope);
              expr(node.right, scope); expr(node.test, scope);
              for (let pass = 0; pass < 2; pass++) { stmt(node.body, scope); expr(node.update, scope); }
            } catch (error) { journals.pop(); throw error; }
            const context = stateContext();
            journalMerge(journals.pop().log, context);
            result.exports = joinValues([exported, result.exports], context);
            break;
          } else {
            const initial = snapshot(scope), before = initial.scope, exported = initial.exports;
            if (node.init?.type === 'VariableDeclaration') stmt(node.init, scope); else expr(node.init, scope);
            expr(node.right, scope); expr(node.test, scope);
            // Two bounded passes catch simple loop-carried values. Merge the
            // zero-iteration path so a loop cannot erase a pre-existing secret.
            for (let pass = 0; pass < 2; pass++) { stmt(node.body, scope); expr(node.update, scope); }
            joinScopes(scope, before, scope.clone());
            result.exports = merge(exported, result.exports);
            break;
          }
          case 'TryStatement': if (JOURNAL) {
            const before = result.exports;
            openJournal();
            let normal;
            try { normal = stmt(node.block, scope); } catch (error) { journals.pop(); throw error; }
            const journal = journals.pop();
            let caught = clean();
            if (node.handler) {
              const context = stateContext();
              journalMerge(journal.log, context);
              result.exports = joinValues([before, result.exports], context);
              caught = branches(scope, s => stmt(node.handler, s), () => clean());
            }
            const final = stmt(node.finalizer, scope);
            return merge(normal, caught, final);
          } else {
            const before = snapshot(scope);
            const normal = stmt(node.block, scope);
            let caught = clean();
            if (node.handler) {
              // Exceptions can arise before or after modeled writes. Keep both
              // entry states, then join the normal and caught continuations.
              const completed = snapshot(scope);
              joinScopes(scope, before.scope, completed.scope);
              result.exports = merge(before.exports, completed.exports);
              caught = branches(scope, s => stmt(node.handler, s), () => clean());
            }
            const final = stmt(node.finalizer, scope);
            return merge(normal, caught, final);
          }
          case 'CatchClause': { const local = new Scope(scope); bind(node.param, clean(), local); return stmt(node.body, local); }
          case 'ImportDeclaration': {
            const value = load(node.source.value);
            for (const s of node.specifiers) scope.set(s.local.name,
              s.type === 'ImportSpecifier' ? property(value, s.imported.name ?? s.imported.value) :
              s.type === 'ImportDefaultSpecifier' && value.kind === 'module-namespace' ? property(value, 'default') : value, true);
            break;
          }
          case 'ExportDefaultDeclaration': {
            const value = expr(node.declaration, scope);
            if (node.declaration.type === 'ClassDeclaration' && node.declaration.id) scope.set(node.declaration.id.name, value, true);
            w(result.exports.props); result.exports.props.set('default', value);
            w(result.exports); result.exports.bits |= value.bits;
            break;
          }
          case 'ExportNamedDeclaration': {
            if (node.declaration) stmt(node.declaration, scope);
            const value = node.source ? load(node.source.value) : null;
            const props = result.exports.props || S(new Map());
            let bits = result.exports.bits || 0;
            for (const s of node.specifiers) {
              const exported = value ? property(value, s.local.name ?? s.local.value) : scope.get(s.local.name) || clean();
              w(props); props.set(s.exported.name ?? s.exported.value, exported);
              bits |= exported.bits || 0;
            }
            if (node.declaration?.type === 'VariableDeclaration') for (const d of node.declaration.declarations) if (d.id.name) {
              const exported = scope.get(d.id.name) || clean();
              w(props); props.set(d.id.name, exported);
              bits |= exported.bits || 0;
            }
            if (['FunctionDeclaration', 'ClassDeclaration'].includes(node.declaration?.type)) {
              const exported = scope.get(node.declaration.id.name) || clean();
              w(props); props.set(node.declaration.id.name, exported);
              bits |= exported.bits || 0;
            }
            // Do not structurally re-merge the complete namespace after every
            // declaration. Generated barrels can contain thousands of exports;
            // repeated whole-map joins are quadratic and previously exhausted a
            // multi-gigabyte heap on Font Awesome's icon package.
            result.exports = S({ bits, kind: 'module-namespace', props });
            break;
          }
          default: gap(); break;
        }
        return clean();
      } catch (error) { error.flowNode ||= node; throw error; }
      finally { depth--; currentNode = previousNode; }
    }
    try {
      stmt(ast, new Scope());
      for (let i = 0; i < callbacks.length; i++) { tick(); invoke(callbacks[i], []); }
    }
    catch (error) {
      result.status = 'budget';
      const node = error.flowNode || currentNode;
      result.gaps.unshift({ index: node.start, nodeType: node.type,
        reason: error.message === 'flow budget' ? 'flow work/depth limit' : `flow evaluator could not complete: ${error.name}: ${error.message}` });
    }
    finally { active.delete(file); }
    return result;
  }
  return { analyze };
}
module.exports = { createFlowAnalysis, internals: { Scope, stateContext, copyState, copyStatePair, joinValues, joinStates } };
