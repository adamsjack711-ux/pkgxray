"use strict";

// Internal collector handoff only. Public evidence/coverage is never consulted
// for identities or invocation-origin authority. Source values stay private.
const crypto = require("node:crypto");
const path = require("node:path").posix;
const { readActionsMappingSubset, readConfiguredPermissionRequest, validWorkflowIdentifier, validWorkflowStepIds, validWorkflowDescription } = require("./actions-workflow-flows");
const { getVerifiedGitSourceIdentity } = require("./git-object-proof");
const LIMITS = Object.freeze({ maxActions: 32, maxInputs: 64, maxInvocations: 128, maxFiles: 100, maxSourceBytes: 8 * 1024 * 1024, maxFileBytes: 4 * 1024 * 1024 });
const CONTEXTS = new WeakMap(), RESULT_CONTEXTS = new WeakMap();
const digest = text => crypto.createHash("sha256").update(text).digest("hex");
const scalar = node => node?.kind === "scalar" ? node.value : undefined;
const mapping = node => node?.kind === "map" && node.children instanceof Map ? node.children : null;
function fail(code) { const error = new Error(`ACTIONS_INPUT_${code}`); error.code = error.message; throw error; }
function literalPath(base, value) {
  if (typeof value !== "string" || !value || value.length > 1024 || !/^[A-Za-z0-9._@/-]+$/.test(value) || value.startsWith("/")) return null;
  const target = path.normalize(path.join(base, value));
  if (target === ".." || target.startsWith("../") || target.split("/").some(part => !part || part === ".git")) return null;
  return target;
}
function origin(value, event) {
  if (typeof value !== "string") return "unknown";
  if (!value.includes("${{")) return "literal";
  if (/^\$\{\{[ \t]*secrets\.[A-Za-z_][A-Za-z0-9_]*[ \t]*\}\}$/.test(value)) return "secret-context";
  const expression = /^\$\{\{[ \t]*(github\.[A-Za-z0-9_.]+)[ \t]*\}\}$/.exec(value)?.[1];
  if (["pull_request", "pull_request_target"].includes(event) && /^(?:github\.event\.pull_request\.(?:title|body|head\.ref)|github\.head_ref)$/.test(expression || "")) return "event-untrusted";
  if (["issues", "issue_comment"].includes(event) && /^github\.event\.issue\.(?:title|body)$/.test(expression || "")) return "event-untrusted";
  if (event === "issue_comment" && expression === "github.event.comment.body") return "event-untrusted";
  return "unknown";
}
function eventName(root) {
  const supported = new Set(["push", "pull_request", "pull_request_target", "issues", "issue_comment", "workflow_dispatch"]);
  const node = root.get("on"), value = scalar(node); if (supported.has(value)) return value;
  const events = mapping(node);
  if (events?.size === 1) { const [name, configuration] = events.entries().next().value; if (supported.has(name) && mapping(configuration)?.size === 0) return name; }
  return undefined;
}
function sourceProfiles(sources, roles, references, gaps) {
  const profiles = [];
  for (const [file, role] of roles) {
    if (role !== "action") continue;
    if (profiles.length >= LIMITS.maxActions) { gaps.add("profile-budget"); break; }
    const text = sources[file]; if (typeof text !== "string") continue;
    let root; try { root = readActionsMappingSubset(text); } catch { gaps.add("metadata-subset"); continue; }
    if (["name", "description", "author"].some(key => root.has(key) && !["scalar", "block"].includes(root.get(key).kind)) || ["outputs", "branding"].some(key => root.has(key) && !mapping(root.get(key)))) { gaps.add("metadata-subset"); continue; }
    if ([...root.keys()].some(key => !["name", "description", "author", "inputs", "outputs", "runs", "branding"].includes(key))) { gaps.add("metadata-subset"); continue; }
    const outputs = mapping(root.get("outputs")), branding = mapping(root.get("branding"));
    if ((outputs && [...outputs].some(([id, node]) => !validWorkflowIdentifier(id) || !mapping(node) || [...node.children].some(([key, field]) => key !== "description" || !["scalar", "block"].includes(field.kind)))) ||
        (branding && [...branding].some(([key, node]) => !["icon", "color"].includes(key) || node.kind !== "scalar"))) { gaps.add("metadata-subset"); continue; }
    const runs = mapping(root.get("runs")), inputs = mapping(root.get("inputs"));
    if (!runs || !runs.has("main") || [...runs].some(([key, node]) => !["scalar", "block"].includes(node.kind) || (["using", "main", "pre", "post"].includes(key) && node.kind !== "scalar")) || [...runs.keys()].some(key => !["using", "main", "pre", "post", "pre-if", "post-if"].includes(key))) { gaps.add("runtime-subset"); continue; }
    if (!["node20", "node24"].includes(scalar(runs?.get("using")))) { gaps.add("runtime-subset"); continue; }
    if ((root.has("inputs") && !inputs) || (inputs && inputs.size > LIMITS.maxInputs)) { gaps.add("input-metadata"); continue; }
    const declarations = [], names = new Set(); let unsupported = false;
    for (const [id, node] of inputs || []) {
      const fields = mapping(node), key = `INPUT_${id.toUpperCase()}`;
      if (!/^[A-Za-z_][A-Za-z0-9_-]{0,127}$/.test(id) || !fields || names.has(key) || [...fields.keys()].some(name => !["description", "required", "default", "deprecationMessage"].includes(name))) { unsupported = true; break; }
      if (["description", "deprecationMessage"].some(key => fields.has(key) && !["scalar", "block"].includes(fields.get(key).kind)) || (fields.has("default") && scalar(fields.get("default")) === undefined) || (fields.has("required") && !["true", "false"].includes(scalar(fields.get("required"))))) { unsupported = true; break; }
      names.add(key); declarations.push(Object.freeze({ id, key, inputHash: digest(id), line: node.line,
        defaultValue: scalar(fields.get("default")), required: scalar(fields.get("required")) === "true" }));
    }
    if (unsupported) { gaps.add("input-metadata"); continue; }
    const roots = [];
    for (const phase of ["main", "pre", "post"]) {
      const node = runs.get(phase); if (!node) continue;
      const target = literalPath(path.dirname(file), scalar(node));
      if (!target || !/\.[cm]?js$/i.test(target) || !Object.hasOwn(sources, target) || !references.some(ref => ref.file === file && ref.target === target && ref.kind === "javascript" && ref.status === "collected")) { gaps.add("runtime-source-missing"); continue; }
      const conditionUnknown = phase !== "main" && runs.has(`${phase}-if`);
      if (conditionUnknown) gaps.add("lifecycle-condition");
      roots.push(Object.freeze({ phase, file: target, line: node.line, conditionUnknown }));
    }
    if (!roots.length) continue;
    profiles.push(Object.freeze({ metadataFile: file, metadataSHA256: digest(text), runtime: scalar(runs.get("using")), inputs: Object.freeze(declarations), roots: Object.freeze(roots) }));
  }
  return profiles;
}
function validInvocationStepShape(step) {
  const fields=step.fields, uses=fields.has("uses"), run=fields.has("run");
  if ([...fields.keys()].some(key=>!["name","id","uses","run","with","env","if","shell","working-directory","timeout-minutes","continue-on-error"].includes(key))) return false;
  if (uses===run || (uses && scalar(fields.get("uses"))===undefined) || (run && !["scalar","block"].includes(fields.get("run")?.kind))) return false;
  if (fields.has("with") && (!uses || !mapping(fields.get("with")) || [...fields.get("with").children.values()].some(value=>!["scalar","block"].includes(value.kind)))) return false;
  if (uses && ["shell","working-directory"].some(key=>fields.has(key))) return false;
  if (fields.has("env") && (!mapping(fields.get("env")) || [...fields.get("env").children.values()].some(value=>!["scalar","block"].includes(value.kind)))) return false;
  return !["if","shell","working-directory","timeout-minutes","continue-on-error"].some(key=>fields.has(key)&&!["scalar","block"].includes(fields.get(key)?.kind));
}
function invocationProfiles(sources, roles, profiles, identities, localReferences, ambiguous, gaps) {
  const invocations = [];
  for (const [file, role] of roles) {
    if (role !== "workflow") continue;
    let root; try { root = readActionsMappingSubset(sources[file]); } catch { gaps.add("invocation-subset"); continue; }
    const jobs = mapping(root.get("jobs")); if (!eventName(root) || ["name", "run-name"].some(key => root.has(key) && !validWorkflowDescription(root.get(key))) || !jobs || [...jobs.keys()].some(name => !validWorkflowIdentifier(name)) || (root.has("permissions") && !readConfiguredPermissionRequest(root.get("permissions"))) || [...root.keys()].some(key => !["name", "run-name", "on", "jobs", "permissions"].includes(key))) { gaps.add("invocation-context"); continue; }
    for (const job of jobs.values()) {
      const fields = mapping(job), steps = fields?.get("steps");
      if (!fields || (fields.has("name") && !validWorkflowDescription(fields.get("name"))) || [...fields.keys()].some(key => !["name", "runs-on", "steps", "permissions"].includes(key)) || !Array.isArray(steps?.children) || !validWorkflowStepIds(steps.children) || !steps.children.every(validInvocationStepShape) || steps.children.some(step => step.fields.has("name") && !validWorkflowDescription(step.fields.get("name"))) || (fields.has("permissions") && !readConfiguredPermissionRequest(fields.get("permissions"))) || !/^(?:ubuntu-(?:latest|22\.04|24\.04)|macos-latest)$/.test(scalar(fields.get("runs-on")) || "")) { gaps.add("invocation-context"); continue; }
      let revision;
      for (const step of steps.children) {
        const nodes = step.fields, uses = scalar(nodes.get("uses"));
        if ([...nodes.keys()].some(key => !["name", "id", "uses", "with"].includes(key)) || typeof uses !== "string") { revision = undefined; gaps.add("invocation-context"); continue; }
        const withMap = mapping(nodes.get("with"));
        if (nodes.has("with") && !withMap) { revision = undefined; continue; }
        if (/^actions\/checkout@[a-f0-9]{40}$/.test(uses)) {
          const ref = scalar(withMap?.get("ref")), repository = scalar(withMap?.get("repository")), selectedPath = scalar(withMap?.get("path"));
          const supported = (!withMap || [...withMap.keys()].every(key => ["ref", "repository", "path", "persist-credentials", "fetch-depth"].includes(key))) &&
            (!withMap?.has("repository") || repository === "${{ github.repository }}") && (!withMap?.has("path") || selectedPath === ".") &&
            (!withMap?.has("persist-credentials") || ["true", "false"].includes(scalar(withMap.get("persist-credentials")))) &&
            (!withMap?.has("fetch-depth") || /^\d{1,6}$/.test(scalar(withMap.get("fetch-depth")) || ""));
          revision = supported && /^[a-f0-9]{40}$/.test(ref || "") ? ref : undefined;
          if (!revision) gaps.add("checkout-identity-unresolved"); continue;
        }
        if (!uses.startsWith("./")) { revision = undefined; gaps.add("remote-invocation-unresolved"); continue; }
        const relative = uses.slice(2);
        if (uses !== "./" && (!relative || relative.split("/").some(part => !part || part === "." || part === ".." || part.endsWith(".") || part.toLowerCase() === ".git") || !/^[A-Za-z0-9._@/-]+$/.test(relative))) { revision = undefined; gaps.add("invocation-context"); continue; }
        const target = uses === "./" ? "." : relative, profile = profiles.find(candidate => path.dirname(candidate.metadataFile) === target);
        if (!profile) { revision = undefined; gaps.add("invocation-source-missing"); continue; }
        if (invocations.length >= LIMITS.maxInvocations) { gaps.add("invocation-budget"); return invocations; }
        const collected = localReferences.some(ref => ref.file === file && ref.line === nodes.get("uses").line && ref.target === profile.metadataFile && ref.kind === "action" && ref.status === "collected");
        const verified = !ambiguous && collected && revision && identities.get(profile.metadataFile)?.revision === revision &&
          profile.roots.every(entry => identities.get(entry.file)?.revision === revision);
        const bindings = [], supportedInputs = !withMap || [...withMap.keys()].every(key => profile.inputs.some(input => input.id === key));
        if (!supportedInputs) gaps.add("input-override-unresolved");
        if (verified) for (const declaration of profile.inputs) {
          const withValue = withMap?.get(declaration.id);
          const configured = withValue ? scalar(withValue) : declaration.defaultValue;
          const configuredOrigin = withValue ? origin(configured, eventName(root)) : typeof configured === "string" && !configured.includes("${{") ? "literal" : "unknown";
          if (!withValue && typeof configured === "string" && configured.includes("${{")) gaps.add("dynamic-default");
          bindings.push(Object.freeze({ key: declaration.key, origin: supportedInputs ? configuredOrigin : "unknown", literal: supportedInputs && configuredOrigin === "literal" ? configured : undefined, inputHash: declaration.inputHash, line: withValue?.line || declaration.line }));
        }
        invocations.push(Object.freeze({ metadataFile: profile.metadataFile, callerFile: file, callerLine: step.line,
          identityResolved: Boolean(verified), bindings: Object.freeze(bindings), invocationHash: digest(`${digest(sources[file])}:${step.line}:${profile.metadataSHA256}`) }));
        if (!verified) gaps.add("invocation-identity-unresolved");
        // An action can mutate runner/workspace state. No later invocation
        // inherits the identity until another supported checkout request.
        revision = undefined;
      }
    }
  }
  return invocations;
}
function selectedActionSources({ sourceFiles, metadataRoles, runtimeReferences = [], moduleSources = new Map(), completeSourceFiles, truncatedSourceFiles = new Set() } = {}, requireComplete = true) {
  if (!sourceFiles || !(metadataRoles instanceof Map) || !(moduleSources instanceof Map) || !(completeSourceFiles instanceof Set) || !(truncatedSourceFiles instanceof Set)) fail("CAPTURE_CONTEXT");
  const selected = Object.create(null);
  for (const [file, role] of metadataRoles) if (role === "action" && Object.hasOwn(sourceFiles, file)) selected[file] = sourceFiles[file];
  for (const ref of runtimeReferences) if (metadataRoles.get(ref.file) === "action" && ["javascript", "composite-node"].includes(ref.kind) && ref.status === "collected" && Object.hasOwn(sourceFiles, ref.target)) selected[ref.target] = sourceFiles[ref.target];
  for (const [file, text] of moduleSources) {
    if (Object.hasOwn(sourceFiles, file) && sourceFiles[file] !== text) fail("SOURCE_COLLISION");
    selected[file] = text;
  }
  for (const file of Object.keys(selected)) if (!completeSourceFiles.has(file) || truncatedSourceFiles.has(file)) {
    if (requireComplete) fail("INCOMPLETE_CAPTURE"); else delete selected[file];
  }
  return selected;
}
function createCollectedActionContext({ sourceFiles, metadataRoles, runtimeReferences = [], localReferences = [], moduleSources = new Map(), completeSourceFiles, truncatedSourceFiles = new Set(), ambiguousMetadataFiles = new Set(), moduleReferences = [], moduleFormats = [], collectionGaps = [], discoveryAstNodes = 0, largeInputFlowFiles = new Set(), sourceContext, verifiedActionGitResult } = {}) {
  if (!sourceFiles || !(metadataRoles instanceof Map) || !(moduleSources instanceof Map) || !(completeSourceFiles instanceof Set) || !(truncatedSourceFiles instanceof Set) || !(ambiguousMetadataFiles instanceof Set) || !["workspace", "action-repository"].includes(sourceContext)) fail("CAPTURE_CONTEXT");
  const sources = Object.create(null), identities = new Map(); let bytes = 0;
  for (const [file, text] of [...Object.entries(sourceFiles), ...moduleSources]) {
    if (Object.hasOwn(sources, file)) { if (sources[file] !== text) fail("SOURCE_COLLISION"); continue; }
    if (Object.keys(sources).length >= LIMITS.maxFiles || typeof text !== "string" || Buffer.byteLength(text) > LIMITS.maxFileBytes || (bytes += Buffer.byteLength(text)) > LIMITS.maxSourceBytes) fail("CAPTURE_BUDGET");
    sources[file] = text;
  }
  const selected = selectedActionSources({ sourceFiles, metadataRoles, runtimeReferences, moduleSources, completeSourceFiles, truncatedSourceFiles }, verifiedActionGitResult !== undefined);
  const incomplete = Object.keys(sources).some(file => !completeSourceFiles.has(file) || truncatedSourceFiles.has(file));
  for (const file of Object.keys(sources)) if (!completeSourceFiles.has(file) || truncatedSourceFiles.has(file)) delete sources[file];
  if (verifiedActionGitResult !== undefined) {
    if (!Object.keys(selected).length) fail("EMPTY_SELECTION");
    for (const [file, text] of Object.entries(selected)) {
      const identity = getVerifiedGitSourceIdentity(verifiedActionGitResult, file, text); if (!identity) fail("IDENTITY_MISMATCH"); identities.set(file, identity);
    }
  }
  const gaps = new Set(collectionGaps.map(gap => typeof gap === "string" ? gap : gap.kind)); if (incomplete) gaps.add("incomplete-source"); if (ambiguousMetadataFiles.size) gaps.add("metadata-role-ambiguous");
  const profiles = sourceProfiles(sources, metadataRoles, runtimeReferences, gaps);
  const invocations = sourceContext === "workspace" ? invocationProfiles(sources, metadataRoles, profiles, identities, localReferences, ambiguousMetadataFiles.size > 0, gaps) : [];
  if (sourceContext === "action-repository") gaps.add("caller-unknown");
  if (!(largeInputFlowFiles instanceof Set)) fail("CAPTURE_CONTEXT");
  const largeCaps=require("./actions-large-input-flows").LIMITS, largeFiles=[...largeInputFlowFiles].filter(file=>profiles.some(profile=>profile.roots.some(root=>root.file===file)));let largeBytes=0;
  if (largeFiles.length>largeCaps.maxFiles) fail("CAPTURE_BUDGET");
  for (const file of largeFiles) {
    if (!Object.hasOwn(selected,file)||!completeSourceFiles.has(file)||truncatedSourceFiles.has(file)||!runtimeReferences.some(ref=>ref.target===file&&ref.kind==="javascript"&&ref.status==="collected"&&metadataRoles.get(ref.file)==="action")||Buffer.byteLength(selected[file])>largeCaps.maxFileBytes||(largeBytes+=Buffer.byteLength(selected[file]))>largeCaps.maxTotalBytes) fail("CAPTURE_CONTEXT");
  }
  const context = Object.freeze({}), analysisSources = Object.assign(Object.create(null), selected);
  const workflowSourceIdentities = [...metadataRoles].filter(([file, role]) => role === "workflow" && Object.hasOwn(sources, file)).map(([file]) => Object.freeze({ file, sha256: digest(sources[file]), gitAuthenticatedByActionProof: false }));
  if (!Array.isArray(moduleReferences) || moduleReferences.length > 512 || !Array.isArray(moduleFormats) || moduleFormats.length > LIMITS.maxFiles || !Number.isSafeInteger(discoveryAstNodes) || discoveryAstNodes < 0 || discoveryAstNodes > 200001) fail("CAPTURE_BUDGET");
  const referenceSnapshot = Object.freeze(moduleReferences.map(ref => Object.freeze({ from:ref.from,line:ref.line,request:ref.request,target:ref.target,kind:ref.kind,status:ref.status,reason:ref.reason })));
  const formatSnapshot = Object.freeze(moduleFormats.map(ref => Object.freeze({ file:ref.file,format:ref.format,reason:ref.reason })));
  CONTEXTS.set(context, Object.freeze({ sources: Object.freeze(analysisSources), largeInputFlowFiles:Object.freeze(largeFiles), moduleReferences:referenceSnapshot,moduleFormats:formatSnapshot,discoveryAstNodes, workflowSourceIdentities: Object.freeze(workflowSourceIdentities), profiles: Object.freeze(profiles), invocations: Object.freeze(invocations), gaps: Object.freeze([...gaps]), sourceContext, sourceBytes: bytes }));
  return context;
}
function getCollectedActionContext(context) { return CONTEXTS.get(context); }
function rememberActionInputContext(result, context) { if (!CONTEXTS.has(context)) fail("CAPTURE_CONTEXT"); RESULT_CONTEXTS.set(result, context); }
function getScannedActionInputContext(result) { return RESULT_CONTEXTS.get(result); }
function publicActionInputIntegrity(value) {
  const base = require("./git-object-proof").publicGitObjectIntegrity(value); if (!base) return undefined;
  const count = n => Number.isSafeInteger(n) && n >= 0 && n <= LIMITS.maxFiles ? n : null;
  const metadataFiles = count(value.metadataFiles), runtimeFiles = count(value.runtimeFiles), importFiles = count(value.importFiles);
  const consistent = metadataFiles !== null && runtimeFiles > 0 && importFiles !== null && metadataFiles + runtimeFiles + importFiles === base.selectedPathCount;
  return { ...base, selectedPathsVerified: base.selectedPathsVerified && consistent, treeInventoryComplete: base.treeInventoryComplete && consistent,
    scope: "selected-action-metadata-runtime-imports", metadataFiles, runtimeFiles, importFiles, workflowSourceAuthenticated: false };
}
module.exports = { createCollectedActionContext, getCollectedActionContext, selectedActionSources, rememberActionInputContext, getScannedActionInputContext, publicActionInputIntegrity, LIMITS };
