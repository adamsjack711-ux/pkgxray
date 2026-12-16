"use strict";

// Source candidates only. Neither Actions expressions nor helper code execute.
const { readActionsContextMappingSubset, LIMITS } = require("./actions-workflow-flows");
const { parseModule } = require("./js-parse");
const { sensitivePath } = require("./cargo-source-references");
const AST_LIMITS = require("./actions-input-discovery").LIMITS;
const scalar = node => node?.kind === "scalar" ? node.value : null;
const mapping = node => node?.kind === "map" && node.children instanceof Map ? node.children : null;
const MAX_SCRIPT_BYTES = 16384;
const PREFIX = "PKGXRAY_WORKSPACE_LITERAL/";
function helperCalls(text) {
  if (Buffer.byteLength(text) > MAX_SCRIPT_BYTES) return [];
  // This exact expression is the only recognized anchor. Replacing it also
  // permits a template literal whose sole apparent substitution is Actions
  // syntax; any remaining JavaScript template expression stays dynamic.
  const source = text.replaceAll("${{ github.workspace }}/", PREFIX);
  if (source.includes("${{")) return [];
  let ast;
  try { ast = parseModule(source); } catch { return []; }
  const pending = [[ast, 0]], candidates = []; let nodes = 0, shadowed = false;
  const bindsRequire = pattern => {
    const work = [pattern]; let count = 0;
    while (work.length) {
      if (++count > AST_LIMITS.maxFileNodes) return true;
      const node = work.pop(); if (!node) continue;
      if (node.type === "Identifier" && node.name === "require") return true;
      if (node.type === "RestElement") work.push(node.argument);
      if (node.type === "AssignmentPattern") work.push(node.left);
      if (node.type === "ArrayPattern") work.push(...node.elements);
      if (node.type === "ObjectPattern") for (const field of node.properties) work.push(field.value || field.argument);
    }
    return false;
  };
  while (pending.length) {
    const [node, depth] = pending.pop();
    if (++nodes > AST_LIMITS.maxFileNodes || depth > AST_LIMITS.maxDepth) return [];
    // Conservative across the whole inline script, including nested scopes.
    if ((node.type === "VariableDeclarator" && bindsRequire(node.id)) ||
        ((node.type.includes("Function") || node.type === "CatchClause") && (node.params || [node.param]).some(bindsRequire)) ||
        (["FunctionDeclaration", "FunctionExpression", "ClassDeclaration", "ClassExpression"].includes(node.type) && node.id?.name === "require") ||
        (node.type.startsWith("Import") && node.local?.name === "require") ||
        ((["AssignmentExpression", "UpdateExpression", "ForInStatement", "ForOfStatement"].includes(node.type)) && bindsRequire(node.left || node.argument)) ||
        (node.type === "CallExpression" && node.callee?.name === "eval")) shadowed = true;
    if (node.type === "CallExpression" && !node.optional && node.callee.type === "Identifier" && node.callee.name === "require" && node.arguments.length === 1) {
      const argument = node.arguments[0];
      const value = argument.type === "Literal" ? argument.value : argument.type === "TemplateLiteral" && argument.expressions.length === 0 ? argument.quasis[0].value.cooked : null;
      // Require raw source to contain the anchor too, rather than accepting an
      // authored sentinel or a JavaScript escaped/constructed expression.
      const raw = source.slice(argument.start, argument.end);
      if (typeof value === "string" && value.startsWith(PREFIX) && raw.includes(PREFIX)) {
        const target = value.slice(PREFIX.length), parts = target.split("/");
        if (target.length <= 1024 && !sensitivePath(target) && /^[A-Za-z0-9._/-]+\.[cm]?js$/.test(target) && parts.length <= 32 && parts.every(part => part && part.length <= 255 && part.toLowerCase() !== "node_modules" && part !== "." && part !== ".." && !part.endsWith(".") && part.toLowerCase() !== ".git" && !/^(?:con|prn|aux|nul|com[0-9]|lpt[0-9])(?:\.|$)/i.test(part))) candidates.push({ target });
      }
    }
    for (const [key, value] of Object.entries(node)) {
      if (["loc", "start", "end"].includes(key)) continue;
      if (Array.isArray(value)) { for (const child of value) if (child?.type) pending.push([child, depth + 1]); }
      else if (value?.type) pending.push([value, depth + 1]);
    }
  }
  return shadowed || candidates.length > AST_LIMITS.maxReferences ? [] : candidates;
}
function workflowWorkspaceHelpers(text) {
  if (Buffer.byteLength(text) > LIMITS.maxFileBytes) return [];
  // An authored sentinel cannot stand in for a recognized workspace anchor.
  if (text.includes(PREFIX)) return [];
  let root;
  try { root = readActionsContextMappingSubset(text); } catch { return []; }
  const jobs = mapping(root.get("jobs")); if (!jobs || jobs.size > LIMITS.maxJobs) return [];
  const result = []; let steps = 0;
  for (const job of jobs.values()) {
    const sequence = mapping(job)?.get("steps");
    if (!Array.isArray(sequence?.children)) continue;
    if ((steps += sequence.children.length) > LIMITS.maxSteps) return [];
    for (const step of sequence.children) {
      const fields = step.fields, uses = scalar(fields.get("uses"));
      if (!/^actions\/github-script@[A-Za-z0-9_.-]+$/.test(uses || "") || fields.has("run") || fields.has("shell")) continue;
      const script = mapping(fields.get("with"))?.get("script");
      if (!["scalar", "block"].includes(script?.kind) || script.sourceBytes > MAX_SCRIPT_BYTES) continue;
      for (const candidate of helperCalls(script.value)) result.push({ ...candidate, line: script.line });
    }
  }
  return result;
}
module.exports = { workflowWorkspaceHelpers };
