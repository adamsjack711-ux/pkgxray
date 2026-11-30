'use strict';
const acorn = require('./vendor/acorn/acorn');
const MODULES = new Set(['http', 'https', 'node:http', 'node:https']);
const METHODS = new Set(['get', 'request']);
const LIMITS = Object.freeze({ bytes: 1024 * 1024, nodes: 50000, depth: 128 });

// Syntax observations only. This does not execute code, establish reachability,
// resolve aliases or claim a complete network inventory. Unknown forms stay unknown.
function directHttpCalls(source) {
  if (typeof source !== 'string' || source.length > LIMITS.bytes || Buffer.byteLength(source) > LIMITS.bytes) {
    return { status: 'unsupported', reason: 'source-budget', calls: [] };
  }
  // Avoid parsing files with no candidate; this prefilter never establishes a fact.
  if (!source.includes('require')) return { status: 'parsed', calls: [] };
  let ast;
  try {
    ast = acorn.parse(source, { ecmaVersion: 'latest', sourceType: 'module', locations: true,
      allowReturnOutsideFunction: true, allowAwaitOutsideFunction: true, allowHashBang: true });
  } catch {
    return { status: 'unsupported', reason: 'syntax', calls: [] };
  }
  function scope(parent, isFunction = false) { return { parent, isFunction, names: new Set() }; }
  function names(pattern, target) {
    if (!pattern) return;
    const pending = [pattern];
    while (pending.length) {
      const p = pending.pop();
      if (p.type === 'Identifier') target.add(p.name);
      else if (p.type === 'RestElement') pending.push(p.argument);
      else if (p.type === 'AssignmentPattern') pending.push(p.left);
      else if (p.type === 'ArrayPattern') pending.push(...p.elements.filter(Boolean));
      else if (p.type === 'ObjectPattern') for (const property of p.properties) pending.push(property.type === 'RestElement' ? property.argument : property.value);
    }
  }
  const root = scope(null, true), pending = [{ node: ast, env: root, depth: 0 }], calls = [], assignments = [];
  let count = 0;
  try {
    while (pending.length) {
      const { node, env: parent, depth } = pending.pop();
      if (++count > LIMITS.nodes || depth > LIMITS.depth) throw Error('budget');
      let env = parent;
      if (['FunctionDeclaration', 'FunctionExpression', 'ArrowFunctionExpression'].includes(node.type)) {
        if (node.type === 'FunctionDeclaration' && node.id) {
          parent.names.add(node.id.name);
          // CommonJS sloppy-mode Annex B may hoist a block function binding.
          // Suppress conservatively across its containing function as well.
          if (node.id.name === 'require') {
            let owner = parent;
            while (!owner.isFunction && owner.parent) owner = owner.parent;
            owner.names.add('require');
          }
        }
        env = scope(parent, true);
        if (node.id) env.names.add(node.id.name);
        for (const parameter of node.params) names(parameter, env.names);
      } else if (['BlockStatement', 'ForStatement', 'ForInStatement', 'ForOfStatement', 'SwitchStatement', 'StaticBlock'].includes(node.type)) {
        env = scope(parent);
      } else if (node.type === 'CatchClause') {
        env = scope(parent); names(node.param, env.names);
      } else if (node.type === 'ClassExpression') {
        env = scope(parent); if (node.id) env.names.add(node.id.name);
      }
      if (node.type === 'ClassDeclaration' && node.id) env.names.add(node.id.name);
      if (node.type === 'ImportDeclaration') for (const item of node.specifiers) env.names.add(item.local.name);
      if (node.type === 'VariableDeclaration') {
        let target = env;
        if (node.kind === 'var') while (!target.isFunction && target.parent) target = target.parent;
        for (const declaration of node.declarations) names(declaration.id, target.names);
      }
      if (node.type === 'AssignmentExpression' || node.type === 'UpdateExpression') {
        const assigned = new Set(); names(node.left || node.argument, assigned);
        if (assigned.has('require')) assignments.push(env);
      }
      if (node.type === 'CallExpression' && !node.optional) {
        const method = node.callee, loader = method?.object;
        if (method?.type === 'MemberExpression' && !method.computed && !method.optional && METHODS.has(method.property.name) &&
            loader?.type === 'CallExpression' && !loader.optional && loader.callee.type === 'Identifier' && loader.callee.name === 'require' &&
            loader.arguments.length === 1 && loader.arguments[0].type === 'Literal' && MODULES.has(loader.arguments[0].value)) {
          calls.push({ node, env });
        }
      }
      for (const key of Object.keys(node)) {
        const value = node[key];
        if (Array.isArray(value)) {
          for (let i = value.length - 1; i >= 0; i--) if (value[i] && typeof value[i].type === 'string') pending.push({ node: value[i], env, depth: depth + 1 });
        } else if (value && typeof value.type === 'string') pending.push({ node: value, env, depth: depth + 1 });
      }
    }
  } catch {
    return { status: 'unsupported', reason: 'ast-budget', calls: [] };
  }
  function shadowed(env) {
    for (let current = env; current; current = current.parent) if (current.names.has('require')) return true;
    return false;
  }
  // Reassignment of the unbound CommonJS loader may affect every call. Suppress
  // this narrow observation conservatively, including calls before assignment.
  if (assignments.some(env => !shadowed(env))) return { status: 'unsupported', reason: 'require-reassigned', calls: [] };
  return { status: 'parsed', calls: calls.filter(({ env }) => !shadowed(env)).map(({ node }) => ({
    start: node.start, end: node.end, line: node.loc.start.line
  })).sort((a, b) => a.start - b.start) };
}
module.exports = { directHttpCalls, LIMITS };
