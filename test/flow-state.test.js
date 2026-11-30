"use strict";

// Differential tests for the flow analyser's state copy and join. The fast
// implementations in src/flow-analysis.js must build exactly the structures
// (including aliasing and cycles) and throw exactly the budget errors of the
// original code, which is embedded below as the reference.
const test = require("node:test");
const assert = require("node:assert/strict");
const { internals } = require("../src/flow-analysis");

const { Scope, stateContext, copyState, copyStatePair, joinValues, joinStates } = internals;
const clean = () => ({ bits: 0 });

// ---- Reference: src/flow-analysis.js at b536a89 (before optimisation) ------
function refTick(context, depth) {
  if (++context.work > 40000 || depth > 128) throw new Error('flow state budget');
}
function refCopyState(value, context = stateContext(), depth = 0) {
  if (!value || typeof value !== 'object') return value;
  const previous = context.copies.get(value);
  if (previous !== undefined) return previous;
  refTick(context, depth);
  if (value.kind === 'function' && value.node && value.scope && Object.keys(value).length === 4) {
    const out = { bits: value.bits, kind: 'function', node: value.node, scope: null };
    context.copies.set(value, out);
    out.scope = refCopyState(value.scope, context, depth + 1);
    return out;
  }
  if (value.bits !== undefined && Object.keys(value).length === 1) {
    const out = { bits: value.bits };
    context.copies.set(value, out);
    return out;
  }
  const out = value instanceof Scope ? new Scope() : Array.isArray(value) ? [] : value instanceof Map ? new Map() : {};
  context.copies.set(value, out);
  if (value instanceof Map) for (const [key, item] of value) out.set(key, refCopyState(item, context, depth + 1));
  else for (const key of Object.keys(value)) out[key] = key === 'node' ? value[key] : refCopyState(value[key], context, depth + 1);
  return out;
}
function refJoinMemo(values, context, create) {
  let table = context.joins;
  for (const value of values) {
    if (!table.has(value)) table.set(value, new Map());
    table = table.get(value);
  }
  if (table.has(null)) return [table.get(null), true];
  const out = create(); table.set(null, out); return [out, false];
}
function refJoinValues(values, context, depth = 0) {
  const present = values.filter(Boolean);
  if (present.length === 1) return present[0];
  if (present.length && present.every(v => v === present[0])) return present[0];
  refTick(context, depth);
  const [out, seen] = refJoinMemo(present, context, () => ({ bits: present.reduce((n, v) => n | v.bits, 0) }));
  if (seen) return out;
  if (present.length && present.every(v => v.kind === 'function' && v.node === present[0].node)) {
    out.kind = 'function'; out.node = present[0].node;
    out.scope = refJoinStates(null, present.map(v => v.scope), context, depth + 1);
  }
  else if (present.some(v => v.node || v.target || v.kind === 'alternatives')) {
    const alternatives = [...new Set(present.flatMap(v => v.alternatives || [v]))];
    Object.assign(out, { kind: 'alternatives', alternatives: alternatives.slice(0, 16), overflow: alternatives.length > 16 || present.some(v => v.overflow) });
    return out;
  }
  if (present.length && present.every(v => v.kind === present[0].kind)) out.kind = present[0].kind;
  if (present.length && present.every(v => Object.hasOwn(v, 'value') && v.value === present[0].value)) out.value = present[0].value;
  const keys = new Set(present.flatMap(v => v.props ? [...v.props.keys()] : []));
  if (keys.size || present.some(v => v.props)) out.props = new Map([...keys].map(k => [k, refJoinValues(present.map(v => v.props?.get(k) || clean()), context, depth + 1)]));
  if (present.some(v => v.elements)) {
    const length = Math.max(...present.map(v => v.elements?.length || 0));
    out.elements = Array.from({ length }, (_, i) => refJoinValues(present.map(v => v.elements?.[i] || clean()), context, depth + 1));
  }
  return out;
}
function refJoinStates(dest, scopes, context = stateContext(), depth = 0) {
  if (scopes.every(s => !s)) return null;
  refTick(context, depth);
  const [out, seen] = refJoinMemo(scopes, context, () => dest || new Scope());
  if (seen) return out;
  out.parent = refJoinStates(out.parent, scopes.map(s => s?.parent), context, depth + 1);
  const keys = new Set(scopes.flatMap(s => s ? [...s.vars.keys()] : []));
  const entries = [...keys].map(key => [key, scopes.map(s => s?.get(key) || clean())]);
  for (const [key, values] of entries) out.vars.set(key, refJoinValues(values, context, depth + 1));
  return out;
}
// ---------------------------------------------------------------------------

// Canonical form of a state graph: objects are numbered in first-visit order,
// so equal forms mean equal structure, key order, values and aliasing. AST
// nodes are compared by identity.
function canonical(root, astIds) {
  const ids = new Map();
  const out = [];
  (function visit(value) {
    if (!value || typeof value !== "object") { out.push(typeof value === "string" ? JSON.stringify(value) : String(value)); return; }
    if (astIds.has(value)) { out.push(`ast${astIds.get(value)}`); return; }
    if (ids.has(value)) { out.push(`#${ids.get(value)}`); return; }
    ids.set(value, ids.size);
    const type = value instanceof Scope ? "Scope" : value instanceof Map ? "Map" : Array.isArray(value) ? "Array" : "Object";
    out.push(`${type}#${ids.get(value)}{`);
    if (value instanceof Map) for (const [k, v] of value) { out.push(String(k), ":"); visit(v); out.push(","); }
    else for (const k of Object.keys(value)) { out.push(k, ":"); visit(value[k]); out.push(","); }
    out.push("}");
  })(root);
  return out.join("");
}

function generator(seed) {
  let state = seed >>> 0;
  const next = () => (state = (Math.imul(state, 1664525) + 1013904223) >>> 0) / 2 ** 32;
  return { next, pick: (list) => list[Math.floor(next() * list.length)], int: (n) => Math.floor(next() * n) };
}

const AST = Array.from({ length: 4 }, (_, i) => ({ type: "FunctionExpression", start: i }));
const AST_IDS = new Map(AST.map((node, i) => [node, i]));

// Random abstract heap: a scope chain whose bindings are flow values with
// shared references, closures over scopes in the chain, props maps, element
// arrays, alternatives and cycles. `size` bounds the number of values.
function randomState(rand, size) {
  const scopes = [new Scope()];
  for (let i = rand.int(3); i > 0; i--) scopes.push(new Scope(scopes[scopes.length - 1]));
  const pool = [];
  const kinds = [undefined, "env", "fetch", "process", "sink", "global"];
  const value = (depth) => {
    if (pool.length && rand.next() < 0.25) return rand.pick(pool);
    const r = rand.next();
    let v;
    if (depth > 4 || r < 0.25) v = { bits: rand.int(8) };
    else if (r < 0.4) v = { bits: rand.int(8), kind: rand.pick(kinds), value: rand.pick(["a", "b", 1, true]) };
    else if (r < 0.55) v = { bits: rand.int(8), kind: "function", node: rand.pick(AST), scope: rand.pick(scopes) };
    else if (r < 0.7) {
      v = { bits: rand.int(8), kind: rand.pick(kinds), props: new Map() };
      for (let i = rand.int(4); i > 0; i--) v.props.set(rand.pick(["a", "b", "c", "then"]), value(depth + 1));
      if (rand.next() < 0.2) v.props.set("self", v);
    } else if (r < 0.8) {
      v = { bits: rand.int(8), kind: "array", elements: [] };
      for (let i = rand.int(4); i > 0; i--) v.elements.push(rand.next() < 0.1 ? undefined : value(depth + 1));
    } else if (r < 0.9) {
      v = { bits: rand.int(8), kind: "alternatives", alternatives: [], overflow: rand.next() < 0.2 };
      for (let i = rand.int(20); i > 0; i--) v.alternatives.push(value(depth + 1));
    } else v = { bits: rand.int(8), kind: "promise-chain", target: value(depth + 1) };
    pool.push(v);
    return v;
  };
  for (let i = 0; i < size; i++) rand.pick(scopes).vars.set(rand.pick(["x", "y", "z", "w", "v", "u"]) + rand.int(size), value(0));
  return scopes[scopes.length - 1];
}

// Unbudgeted deep clone for test setup, preserving classes, aliases and cycles.
function cloneGraph(value, seen = new Map()) {
  if (!value || typeof value !== "object" || AST_IDS.has(value)) return value;
  if (seen.has(value)) return seen.get(value);
  const out = value instanceof Scope ? new Scope() : value instanceof Map ? new Map() : Array.isArray(value) ? [] : {};
  seen.set(value, out);
  if (value instanceof Map) for (const [k, v] of value) out.set(k, cloneGraph(v, seen));
  else for (const k of Object.keys(value)) out[k] = cloneGraph(value[k], seen);
  return out;
}

function outcome(fn) {
  try { return { value: fn() }; } catch (error) { return { error: `${error.name}: ${error.message}` }; }
}

test("copyState matches the original copier, including budget failures", () => {
  for (let seed = 1; seed <= 300; seed++) {
    const size = seed % 50 === 0 ? 30000 : 1 + (seed % 40);
    const state = randomState(generator(seed), size);
    const expected = outcome(() => refCopyState(state));
    const actual = outcome(() => copyState(state));
    assert.equal(actual.error, expected.error, `seed ${seed}`);
    if (!expected.error) assert.equal(canonical(actual.value, AST_IDS), canonical(expected.value, AST_IDS), `seed ${seed}`);
  }
});

test("copyStatePair equals two consecutive copies, including budget failures", () => {
  for (let seed = 1; seed <= 300; seed++) {
    const size = seed % 50 === 0 ? 30000 : 1 + (seed % 40);
    const state = randomState(generator(seed), size);
    const exportsValue = { bits: 0, kind: "module-namespace", props: new Map([["x", state.vars.values().next().value || clean()]]) };
    const expected = outcome(() => {
      const make = () => { const c = stateContext(); return [refCopyState(state, c), refCopyState(exportsValue, c)]; };
      return [make(), make()];
    });
    const actual = outcome(() => {
      const c = stateContext();
      const scopes = copyStatePair(state, c, 0), exported = copyStatePair(exportsValue, c, 0);
      return [[scopes.a, exported.a], [scopes.b, exported.b]];
    });
    assert.equal(actual.error, expected.error, `seed ${seed}`);
    if (expected.error) continue;
    for (const i of [0, 1]) assert.equal(canonical(actual.value[i], AST_IDS), canonical(expected.value[i], AST_IDS), `seed ${seed} copy ${i}`);
    const shared = new Set();
    (function walk(v) { if (v && typeof v === "object" && !AST_IDS.has(v) && !shared.has(v)) { shared.add(v); for (const x of v instanceof Map ? v.values() : Object.values(v)) walk(x); } })(actual.value[0]);
    let overlap = false;
    (function walk(v, seen = new Set()) { if (v && typeof v === "object" && !AST_IDS.has(v) && !seen.has(v)) { seen.add(v); if (shared.has(v)) overlap = true; for (const x of v instanceof Map ? v.values() : Object.values(v)) walk(x, seen); } })(actual.value[1]);
    assert.equal(overlap, false, `seed ${seed}: the two copies must not share objects`);
  }
});

test("joinStates and joinValues match the original join on branch-shaped states", () => {
  for (let seed = 1; seed <= 400; seed++) {
    const size = seed % 80 === 0 ? 20000 : 1 + (seed % 30);
    const base = randomState(generator(seed), size);
    // Two branch states: copies of a common state, each then modified
    // differently, joined into a destination as branches() does.
    const build = () => {
      const a = cloneGraph(base), b = cloneGraph(base), dest = cloneGraph(base);
      const ra = generator(seed * 7 + 1), rb = generator(seed * 7 + 2);
      for (const [scope, rand] of [[a, ra], [b, rb]]) {
        const extra = randomState(rand, 1 + rand.int(6));
        for (const [k, v] of extra.vars) scope.vars.set(rand.next() < 0.5 ? k : [...scope.vars.keys()][0] || k, v);
      }
      return { a, b, dest };
    };
    const ref = build(), cur = build();
    const expected = outcome(() => { const c = stateContext(); refJoinStates(ref.dest, [ref.a, ref.b], c); return refJoinValues([ref.a.vars.values().next().value, ref.b.vars.values().next().value], c); });
    const actual = outcome(() => { const c = stateContext(); joinStates(cur.dest, [cur.a, cur.b], c); return joinValues([cur.a.vars.values().next().value, cur.b.vars.values().next().value], c); });
    assert.equal(actual.error, expected.error, `seed ${seed}`);
    if (expected.error) continue;
    assert.equal(canonical([cur.dest, actual.value], AST_IDS), canonical([ref.dest, expected.value], AST_IDS), `seed ${seed}`);
  }
});

test("joinValues matches the original on edge-case value lists", () => {
  const fn = { bits: 1, kind: "function", node: AST[0], scope: new Scope() };
  const many = Array.from({ length: 20 }, (_, i) => ({ bits: i, node: AST[i % 4] }));
  const cases = [
    [], [null, undefined], [clean()], [clean(), clean()], [fn, fn], [fn, { ...fn, scope: new Scope() }],
    [{ bits: 1, target: clean() }, { bits: 2 }], [{ bits: 0, kind: "alternatives", alternatives: many, overflow: false }, { bits: 0, alternatives: [] , kind: "alternatives"}],
    [{ bits: 0, value: undefined }, { bits: 0 }], [{ bits: 0, value: "a" }, { bits: 0, value: "a" }],
    [{ bits: 0, props: new Map() }, { bits: 0 }], [{ bits: 0, elements: [clean(), , clean()] }, { bits: 0, elements: [] }]
  ];
  for (const values of cases) {
    const expected = outcome(() => refJoinValues(values, stateContext()));
    const actual = outcome(() => joinValues(values, stateContext()));
    assert.equal(actual.error, expected.error);
    if (!expected.error) assert.equal(canonical(actual.value, AST_IDS), canonical(expected.value, AST_IDS), JSON.stringify(values.map(v => v && Object.keys(v))));
  }
});
