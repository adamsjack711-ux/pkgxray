"use strict";

// Experimental, bounded workflow inspection, not a YAML interpreter or a
// transitive audit of referenced actions. Unsupported syntax stays visible.
const fs = require("node:fs/promises");
const constants = require("node:fs").constants;
const path = require("node:path");
const { decodeOriginalSourceUtf8 } = require("./original-source-utf8");
const { auditEvidence, decideVerdict, normalizeEvidence, computeRiskBands } = require("./auditor");
const { authorizationFor } = require("./approval-policy");
const DEFAULT_LIMITS = Object.freeze({ maxFiles: 100, maxFileBytes: 256 * 1024, maxTotalBytes: 4 * 1024 * 1024, maxLocalReferences: 200, maxDepth: 8 });
function publicActionsContextCoverage(value) {
  if(!value||typeof value!=="object"||Array.isArray(value)||!["sourceContext","workspaceRelativeReferencesUnresolved","sourceLimits"].some(key=>Object.hasOwn(value,key)))return undefined;
  const count=(number,max)=>Number.isSafeInteger(number)&&number>=0&&number<=max?number:null;
  return {sourceContext:["workspace","action-repository"].includes(value.sourceContext)?value.sourceContext:null,
    workspaceRelativeReferencesUnresolved:count(value.workspaceRelativeReferencesUnresolved,DEFAULT_LIMITS.maxLocalReferences),
    sourceLimits:Object.fromEntries(Object.entries(DEFAULT_LIMITS).map(([key,max])=>[key,value.sourceLimits?.[key]===0?null:count(value.sourceLimits?.[key],max)]))};
}

function finding(file, line, category, rationale, snippet, severity = "medium") {
  return { file, line, category, severity, rationale, snippet: snippet.slice(0, 512) };
}

// Parse a single-line YAML scalar without treating # inside quotes as comment.
// Other YAML constructs are deliberately unsupported, rather than guessed.
function scalar(raw) {
  raw = raw.trim();
  if (!raw || /^[>|[\]{}&*!]/.test(raw)) return null;
  if (raw.startsWith("#")) return "";
  if (raw[0] === '"') {
    const match = raw.match(/^"(?:[^"\\]|\\.)*"/);
    if (!match || !/^\s*(?:#.*)?$/.test(raw.slice(match[0].length))) return null;
    try { return JSON.parse(match[0]); } catch { return null; }
  }
  if (raw[0] === "'") {
    const match = raw.match(/^'(?:[^']|'')*'/);
    if (!match || !/^\s*(?:#.*)?$/.test(raw.slice(match[0].length))) return null;
    return match[0].slice(1, -1).replace(/''/g, "'");
  }
  return raw.replace(/\s+#.*$/, "").trim();
}

function inspectUses(file, line, value, findings) {
  if (value.includes("${{")) {
    findings.push(finding(file, line, "actions-unresolved-reference", "An action reference contains an expression; its source could not be resolved statically.", value));
  } else if (value.startsWith("./")) {
    findings.push(finding(file, line, "actions-local-source", "This local action or reusable workflow is a source-collection candidate; inspect the local reference ledger for collected files and gaps.", value, "info"));
  } else if (value.startsWith("docker://")) {
    if (!/^docker:\/\/[^\s@]+@sha256:[a-f0-9]{64}$/i.test(value)) {
      findings.push(finding(file, line, "actions-unpinned-container", "The Docker action is not pinned to a SHA-256 image digest. Tags can change without a workflow edit.", value));
    }
  } else if (/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.\/-]+)?@[a-f0-9]{40}$/i.test(value)) {
    // Immutable identity is not evidence of harmless behavior or repo ownership.
  } else if (/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.\/-]+)?@[^\s]+$/.test(value)) {
    findings.push(finding(file, line, "actions-unpinned-reference", "This action or reusable workflow uses a mutable tag, branch, or short commit reference instead of a full 40-character commit SHA.", value));
  } else {
    findings.push(finding(file, line, "actions-unresolved-reference", "The action reference is not a recognized local, Docker, or owner/repository@ref form.", value));
  }
}

function inspectRun(file, line, script, findings) {
  // A known untrusted event field inserted directly into run source can become
  // shell/program syntax. Passing it through env instead is a benign neighbor.
  if (/\$\{\{\s*github\.event\.(?:issue|pull_request|comment|review|discussion)\.(?:title|body)|\$\{\{\s*github\.head_ref\b/.test(script)) {
    findings.push(finding(file, line, "actions-script-injection", "An attacker-controlled event field is interpolated directly into run source. Pass it through an environment variable and quote its use instead.", script, "high"));
  }
  if (/^\s*(?:curl|wget)\s+[^\n]*\|\s*(?:sh|bash|zsh|python\d*)\b/m.test(script)) {
    findings.push(finding(file, line, "actions-remote-execution", "This run step pipes downloaded content directly into an interpreter. The downloaded bytes are not part of this scan.", script));
  }
}

// A shared conservative YAML view drives both findings and literal traversal.
// Block scalar bodies are data here and can never invent metadata references.
function yamlDeclarations(file, content, reasons, mappingHeaders = []) {
  const declarations = [], lines = content.split(/\r?\n/), stack = [], stepLines = new Map();
  let block = null;
  const flush = () => {
    if (block) declarations.push({ ...block, value: block.lines.join("\n") });
    block = null;
  };
  for (let index = 0; index < lines.length; index++) {
    const text = lines[index];
    if (/^\s*(?:#.*)?$/.test(text)) { if (block) block.lines.push(text); continue; }
    const indent = text.match(/^ */)[0].length;
    if (block && indent > block.indent) { block.lines.push(text); continue; }
    flush();
    if (/^ *\t/.test(text)) { reasons.add(`${file}:${index + 1}: tab indentation is unsupported`); continue; }
    if (/^\s*(?:---|\.\.\.)\s*$/.test(text)) { reasons.add(`${file}:${index + 1}: document markers require YAML review`); continue; }
    const entry = text.match(/^( *)(-\s+)?(?:([A-Za-z_][\w-]*)|'([^']+)'|"([^"\\]+)")\s*:\s*(.*)$/);
    if (!entry) {
      if (/^ *-/.test(text)) stepLines.clear();
      reasons.add(`${file}:${index + 1}: YAML syntax outside the supported block-mapping subset`); continue;
    }
    const effectiveIndent = indent + (entry[2] ? entry[2].length : 0);
    while (stack.length && stack[stack.length - 1].indent >= effectiveIndent) stack.pop();
    const key = entry[3] || entry[4] || entry[5], raw = entry[6], ancestors = stack.map(node => node.key);
    const stepIndex = ancestors.indexOf("steps");
    const stepScope = stepIndex >= 0 ? ancestors.slice(0, stepIndex + 1).join("/") : null;
    if (entry[2] && stepScope && stepIndex === ancestors.length - 1) stepLines.set(stepScope, index + 1);
    const context = { file, line: index + 1, key, ancestors, indent: effectiveIndent,
      ...(stepScope && stepLines.has(stepScope) ? { stepLine: stepLines.get(stepScope) } : {}) };
    if (!raw.trim()) mappingHeaders.push(context);
    if (/^[>|][1-9+-]*(?:\s+#.*)?$/.test(raw)) {
      block = { ...context, multiline: true, blockStyle: raw.trim()[0], lines: [] };
      if (["uses", "permissions", "using", "main", "pre", "post", "image"].includes(key)) reasons.add(`${file}:${index + 1}: multiline ${key} scalar is unsupported`);
    } else if (raw.trim()) {
      const value = scalar(raw);
      if (value === null) reasons.add(`${file}:${index + 1}: complex YAML scalar/flow/alias is unsupported`);
      else declarations.push({ ...context, multiline: false, value });
    } else if (permissionScope(ancestors) || (key === "pull_request_target" && ancestors.length === 1 && ancestors[0] === "on")) {
      declarations.push({ ...context, multiline: false, mapping: true, value: "" });
    }
    stack.push({ key, indent: effectiveIndent });
  }
  flush();
  return declarations;
}
function isStep(ancestors) {
  return (ancestors.length===3&&ancestors[0]==="jobs"&&ancestors[2]==="steps") ||
    (ancestors.length===2&&ancestors[0]==="runs"&&ancestors[1]==="steps");
}
function isJob(ancestors) { return ancestors.length === 2 && ancestors[0] === "jobs"; }
function isYaml(file) { return /\.ya?ml$/i.test(file); }
function isWorkflow(file) { return /^\.github\/workflows\/[^/]+\.ya?ml$/i.test(file); }
function isActionMetadata(file) {return /(?:^|\/)action\.ya?ml$/i.test(file);}
function runtimeDeclarations(declarations) {return declarations.filter(ref=>ref.ancestors.length===1&&ref.ancestors[0]==="runs"&&!ref.multiline);}
function executableStep(ancestors,runtime,role) {
  return isStep(ancestors)&&((role==="workflow"&&ancestors[0]==="jobs")||
    (role==="action"&&runtime==="composite"&&ancestors[0]==="runs"));
}
const WRITE_PERMISSIONS = new Set(["actions", "artifact-metadata", "attestations", "checks", "code-quality", "contents", "copilot-requests", "deployments", "discussions", "issues", "packages", "pages", "pull-requests", "security-events", "statuses"]);
function permissionScope(ancestors) {
  if (ancestors.length === 1 && ancestors[0] === "permissions") return "workflow";
  if (ancestors.length === 3 && ancestors[0] === "jobs" && ancestors[2] === "permissions") return "job";
  return null;
}
function inspectWorkflowPermissions(file, declarations, findings, reasons) {
  if (!isWorkflow(file)) return;
  for (const ref of declarations) {
    const scope = permissionScope(ref.ancestors);
    if (!scope) continue;
    if (!WRITE_PERMISSIONS.has(ref.key) && ref.key !== "id-token" && ref.key !== "vulnerability-alerts") {
      reasons.add(`${file}:${ref.line}: unsupported token permission name`); continue;
    }
    const allowed = ref.key === "id-token" || ref.key === "copilot-requests" ? ["write", "none"] : ref.key === "vulnerability-alerts" ? ["read", "none"] : ["read", "write", "none"];
    if (ref.multiline || !allowed.includes(ref.value)) { reasons.add(`${file}:${ref.line}: unsupported token permission value`); continue; }
    if (ref.value !== "write") continue;
    const oidc = ref.key === "id-token";
    findings.push(finding(file, ref.line, oidc ? "actions-oidc-permission" : "actions-write-permission",
      oidc ? `This ${scope}-level declaration allows requesting an OIDC token. It does not itself grant repository write access; review external identity-provider trust conditions and whether every affected job needs token issuance.` :
        `This ${scope}-level declaration requests GITHUB_TOKEN ${ref.key} write access. It can be legitimate; review whether this scope is necessary and limited to the jobs that need it. Effective grants also depend on repository settings and event restrictions, which this scan does not resolve.`,
      `${ref.key}: ${ref.value}`));
  }
  const targetEvent = declarations.some(ref => !ref.multiline &&
    ((ref.key === "on" && ref.ancestors.length === 0 && ref.value === "pull_request_target") ||
     (ref.key === "pull_request_target" && ref.ancestors.length === 1 && ref.ancestors[0] === "on" && ref.value === "")));
  if (!targetEvent) return;
  const checkouts = new Map();
  for (const ref of declarations) {
    if (ref.stepLine && ref.key === "uses" && isStep(ref.ancestors) && ref.ancestors[0] === "jobs" && !ref.multiline && /^actions\/checkout@[^\s]+$/i.test(ref.value)) {
      checkouts.set(`${ref.ancestors[1]}:${ref.stepLine}`, ref);
    }
  }
  for (const ref of declarations) {
    if (ref.key !== "ref" || ref.multiline || ref.ancestors.length !== 4 || ref.ancestors[0] !== "jobs" || ref.ancestors[2] !== "steps" || ref.ancestors[3] !== "with" || !ref.stepLine) continue;
    const checkout = checkouts.get(`${ref.ancestors[1]}:${ref.stepLine}`);
    if (!checkout || !/^\$\{\{\s*(?:github\.event\.pull_request\.head\.(?:sha|ref)|github\.head_ref)\s*\}\}$/.test(ref.value)) continue;
    findings.push(finding(file, ref.line, "actions-privileged-pr-checkout",
      `This pull_request_target workflow requests a pull-request head ref in the actions/checkout step at line ${checkout.line}. Review the privileged event context before using untrusted checkout contents; conditions, checkout protections, effective permissions, secrets and later execution are not resolved. This is a configuration review signal, not evidence that code executed or that malware is present.`, ref.value));
  }
}

function inspectGithubActions(sourceFiles, suppliedCoverage = {}, trustedContext = {}) {
  const findings = [], reasons = new Set(suppliedCoverage.reasons || []);
  reasons.add("Workflow execution, remote action code, imports, container contents and downloaded scripts are not fully modeled");
  let references = 0, runSteps = 0; const flowWorkflowFiles = [];
  const actionFiles=Array.isArray(suppliedCoverage.actionFiles)?new Set(suppliedCoverage.actionFiles):null;
  const workflowFiles=Array.isArray(suppliedCoverage.workflowFiles)?new Set(suppliedCoverage.workflowFiles):null;
  for (const [file, content] of Object.entries(sourceFiles)) {
    if (!isYaml(file)) continue;
    const action=actionFiles?actionFiles.has(file):isActionMetadata(file)&&!isWorkflow(file);
    const workflow=workflowFiles?workflowFiles.has(file):isWorkflow(file);
    const role=action===workflow?null:action?"action":"workflow";
    const declarations = yamlDeclarations(file, content, reasons);
    const using=runtimeDeclarations(declarations).filter(ref=>ref.key==="using");
    const runtime=using.length===1?using[0].value:null;
    if(role==="workflow") { flowWorkflowFiles.push(file); inspectWorkflowPermissions(file, declarations, findings, reasons); }
    for (const { key, value, ancestors, line, multiline } of declarations) {
      const job = role==="workflow"&&isJob(ancestors), step = executableStep(ancestors,runtime,role);
      if (key === "uses" && (job || step) && !multiline) { references++; inspectUses(file, line, value, findings); }
      else if (key === "run" && step) { runSteps++; inspectRun(file, line, value, findings); }
      else if (role==="action"&&runtime==="docker"&&key === "image" && ancestors.length === 1 && ancestors[0] === "runs" && value.startsWith("docker://")) inspectUses(file, line, value, findings);
      else if (role==="workflow" && key === "permissions" && value === "write-all" && (ancestors.length === 0 || job)) {
        findings.push(finding(file, line, "actions-excessive-permissions", "write-all grants every available GITHUB_TOKEN permission at this scope. Review whether specific permissions would suffice.", value));
      }
    }
  }
  const runtimeFiles = Array.isArray(suppliedCoverage.runtimeFiles) ? suppliedCoverage.runtimeFiles.filter(file => Object.hasOwn(sourceFiles,file)) : Object.keys(sourceFiles).filter(file=>/\.(?:[cm]?js)$/i.test(file));
  const javascript = Object.fromEntries(Object.entries(sourceFiles).filter(([file]) => runtimeFiles.includes(file)));
  const sourceCoverage = { ...suppliedCoverage, complete: false, behavioralScope: "github-actions-block-mapping-subset-and-local-entrypoints", runtimeFiles, reasons: [...reasons] };
  const workflowFlows = require("./actions-workflow-flows").inspectWorkflowFlows(sourceFiles, { workflowFiles: flowWorkflowFiles, sourceContext: suppliedCoverage.sourceContext });
  sourceCoverage.workflowFlows = workflowFlows.coverage;
  for (const match of workflowFlows.matches) findings.push(finding(match.file, match.line, "actions-checkout-execution-request",
    "This supported workflow job declares pull_request_target, requests a pull-request head checkout and next requests a workspace script under the same lexical checkout path. This is conditional configuration request linkage under ordinary checkout/shell/runtime bindings. Configured token requests are not actual grants; conditions, checkout success, requested-revision source bytes, filesystem identity, script behavior and execution are unverified. Review this trust boundary; this is not evidence of malware or completed execution.",
    `Event line ${match.eventLine}; job line ${match.jobLine}; checkout line ${match.checkoutLine}; execution request line ${match.line}; configured token ${match.configuredPermissions} (${match.permissionScope}); OIDC requested ${match.oidcRequested}; interpreter ${match.interpreter}; checkout path SHA-256 ${match.checkoutPathSha256}; script path SHA-256 ${match.scriptPathSha256}`));
  const workflowSecretFlows = require("./actions-workflow-secret-flows").inspectWorkflowSecretFlows(sourceFiles, { workflowFiles: flowWorkflowFiles, sourceContext: suppliedCoverage.sourceContext });
  sourceCoverage.workflowSecretFlows = workflowSecretFlows.coverage;
  for (const match of workflowSecretFlows.matches) findings.push(finding(match.file, match.line, "actions-secret-context-request-template",
    "A named secret-context reference is linked through supported workflow environment mappings or same-step shell bindings to an explicit curl body/header operand template. This is conditional configuration/template linkage under ordinary shell and command bindings. Actions expressions substitute before shell parsing and unknown secret bytes can change syntax or operand meaning; no fixed runtime argv, secret value/availability, actual grant, condition outcome, network transmission, execution, exfiltration or maliciousness is established. Review the original source; this fact does not authorize installation.",
    `Secret name SHA-256 ${match.sourceSha256}; source template line ${match.sourceLine}; job line ${match.jobLine}; step line ${match.stepLine}; request template line ${match.line}; operand ${match.operand}`));
  const shellStages = require("./shell-stage-signals").inspectShellStages(sourceFiles, suppliedCoverage.localReferences);
  sourceCoverage.shellStages = shellStages.coverage;
  for (const match of shellStages.matches) {
    const quotedVariable = match.envelopeKind === "file-staged-quoted-variable";
    const staged = quotedVariable || match.envelopeKind === "file-staged-literal-path";
    findings.push(finding(match.file, match.line, "actions-encoded-interpreter-stage",
      quotedVariable
        ? "This complete supported shell source contains one literal pathname assignment in the supported variable namespace, requests canonical base64 decoding to that quoted parameter, then names the same quoted parameter as an interpreter operand. This is lexical binding/request metadata only: inherited variable/readonly state, traps, runtime bindings, physical file identity, symlinks, races, current directory, overwrite behavior, write success, decoded behavior and execution are unverified. Encoding alone does not establish malicious intent or authorize a BLOCK."
        : staged
        ? "This complete supported shell source requests canonical literal base64 decoding to a quoted pathname and then names the byte-identical literal pathname as an interpreter operand. This is lexical same-path request metadata only: physical file identity, symlinks, races, current directory, overwrite behavior, write success, runtime bindings, decoded behavior and execution are unverified. Encoding alone does not establish malicious intent or authorize a BLOCK."
        : "This complete supported shell source contains a canonical literal base64 pipeline ending in an interpreter. Decoding was data-only. Runtime command bindings, pipeline success, decoded-language behavior, branch selection and execution are not established. Encoding alone does not establish malicious intent or authorize a BLOCK.",
      `Literal decoded stage: ${match.decodedBytes} UTF-8 bytes; SHA-256 ${match.decodedSha256}; interpreter ${match.interpreter}; envelope ${match.envelopeKind}${staged ? `; pathname SHA-256 ${match.pathnameSha256}` : ""}`));
  }
  const evidence = { packageName: "GitHub Actions workflows", ecosystem: "GitHubActions", sourceFiles, sourceCoverage };
  const report = auditEvidence(evidence, { textOnlySourceFiles: trustedContext.textOnlySourceFiles });
  // npm registry/manifest completeness does not describe this local workflow
  // scan. Retain neutral text findings and the explicit workflow coverage hold.
  report.findings = report.findings.filter(f => !["missing-package-json", "missing-metadata"].includes(f.category)).concat(findings);
  if (Object.keys(javascript).length) {
    const jsReport = auditEvidence({ packageName: "Local GitHub Action entrypoints", ecosystem: "npm", sourceFiles: javascript,
      sourceCoverage: { ...sourceCoverage, runtimeFiles: Object.keys(javascript) } });
    const seen = new Set(report.findings.map(f => JSON.stringify([f.file, f.category, f.snippet])));
    for (const f of jsReport.findings) {
      if (["missing-package-json", "missing-metadata", "incomplete-source-scan"].includes(f.category)) continue;
      const key = JSON.stringify([f.file, f.category, f.snippet]);
      if (!seen.has(key)) { report.findings.push(f); seen.add(key); }
    }
  }
  report.verdict = decideVerdict(report.findings, normalizeEvidence(evidence));
  report.riskBands = computeRiskBands(report.findings);
  const counts = { references, runSteps, workflows: Object.keys(sourceFiles).filter(file => /^\.github\/workflows\/[^/]+\.ya?ml$/i.test(file)).length, collectedFiles: Object.keys(sourceFiles).length, localReferences: suppliedCoverage.localReferences?.length || 0 };
  report.summary = `Experimental GitHub Actions scan: ${report.verdict.toUpperCase()}; ${counts.workflows} workflow(s), ${references} action reference(s), ${runSteps} run step(s). Referenced code and runtime behavior require review.`;
  // Package-reputation grades are inapplicable to this specialized scan.
  report.grade = "N/A"; report.score = null; report.parameters = {};
  return { schemaVersion: 1, kind: "github-actions", report, sourceFiles, sourceCoverage, counts,
    assessment: { authorization: authorizationFor(report, { sourceCoverage }), sourceComplete: false }, allowed: false };
}

// Literal reference traversal is intentionally narrower than workflow execution.
// Local uses paths are workspace-relative; JS/image fields are action-relative.
async function collectLocalActions(root, sourceFiles, limits, state, signal) {
  const reasons = new Set(state.reasons), references = [], visited = new Set();
  const queue = [];
  let work = 0;
  function resolveLiteral(base, raw) {
    if (typeof raw !== "string" || !raw || raw.length > 1024 || /[\\:\x00-\x1f\x7f$*?{}]/.test(raw) || raw.startsWith("/") || raw.split("/").includes("..")) throw new Error("not a bounded literal path");
    const relative = path.posix.normalize(path.posix.join(base, raw));
    if (!relative || relative === ".." || relative.startsWith("../") || path.posix.isAbsolute(relative)) throw new Error("path escapes project");
    return relative;
  }
  async function regular(relative, kind = "file") {
    const absolute = path.join(root, relative);
    const parts = relative.split("/");
    for (let i = 1; i <= parts.length; i++) {
      signal?.throwIfAborted();
      const current = path.join(root, ...parts.slice(0, i)), stat = await fs.lstat(current);
      if (await fs.realpath(current) !== current || (i < parts.length ? !stat.isDirectory() : kind === "directory" ? !stat.isDirectory() : !stat.isFile())) throw new Error("path contains a link or special file");
    }
    return absolute;
  }
  async function read(relative, kind) {
    const role=kind==="action"?"action":kind==="workflow"?"workflow":null;
    if(role&&state.metadataRoles.has(relative)&&state.metadataRoles.get(relative)!==role){state.ambiguousMetadataFiles.add(relative);throw new Error("Dual workflow/action metadata role is unresolved");}
    if (Object.hasOwn(sourceFiles, relative)) { if (["javascript","composite-node"].includes(kind)) state.runtimeFiles.add(relative); return true; }
    if (Object.hasOwn(state.largeSourceFiles || {}, relative)) return "large-staged";
    const absolute = await regular(relative);
    const handle = await fs.open(absolute, constants.O_RDONLY | (constants.O_NOFOLLOW || 0) | (constants.O_NONBLOCK || 0));
    try {
      const before = await handle.stat(), current = await fs.lstat(absolute);
      if (!before.isFile() || before.dev !== current.dev || before.ino !== current.ino || await fs.realpath(absolute) !== absolute) throw new Error("source path changed before read");
      const large = kind === "javascript" && before.size > limits.maxFileBytes && state.largeLimits;
      if (large && before.nlink > 1) throw new Error("hard-linked large entrypoint is not inspected");
      if (before.nlink > 1) throw new Error("hard-linked local source is not inspected");
      if (!large && (Object.keys(sourceFiles).length >= limits.maxFiles || state.totalBytes >= limits.maxTotalBytes)) throw new Error("shared source budget exhausted");
      if (large && (Object.keys(state.largeSourceFiles).length >= state.largeLimits.maxFiles || before.size > state.largeLimits.maxFileBytes || before.size > state.largeLimits.maxTotalBytes - state.largeBytes)) throw new Error("large entrypoint source budget exhausted");
      const cap = large ? Math.min(state.largeLimits.maxFileBytes, state.largeLimits.maxTotalBytes - state.largeBytes) : Math.min(limits.maxFileBytes, limits.maxTotalBytes - state.totalBytes);
      if (before.size > cap) throw new Error("local source is oversized");
      const buffer = Buffer.alloc(before.size + 1);
      let count = 0;
      while (count < buffer.length) { signal?.throwIfAborted(); const r = await handle.read(buffer, count, Math.min(64 * 1024,buffer.length - count), count); if (!r.bytesRead) break; count += r.bytesRead; }
      const after = await handle.stat(), now = await fs.lstat(absolute);
      if (count !== before.size || before.size !== after.size || before.mtimeMs !== after.mtimeMs || before.ctimeMs !== after.ctimeMs || now.dev !== before.dev || now.ino !== before.ino || await fs.realpath(absolute) !== absolute) throw new Error("local source changed during read");
      const bytes = buffer.subarray(0, count);
      if (bytes.includes(0)) throw new Error("binary local source is unsupported");
      const content = decodeOriginalSourceUtf8(bytes);
      if (large) {
        state.largeSourceFiles[relative] = content; state.completeSourceFiles.add(relative);
        state.largeBytes += count;
        state.largeEntries.push({ file: relative, bytes: count, sha256: require("node:crypto").createHash("sha256").update(bytes).digest("hex"), status: "staged" });
        return "large-staged";
      }
      sourceFiles[relative] = content; state.completeSourceFiles.add(relative);
      state.totalBytes += count;
      if(role)state.metadataRoles.set(relative,role);
      if (["javascript","composite-node"].includes(kind)) state.runtimeFiles.add(relative);
      return true;
    } finally { await handle.close(); }
  }
  async function collect(ref, target, kind, item) {
    if (work >= limits.maxLocalReferences) { reasons.add("local reference limit reached"); return null; }
    const edge = { file: item.file, line: ref.line, target, kind, status: "omitted" };
    references.push(edge);
    work++;
    if (item.depth >= limits.maxDepth) { edge.reason = "local traversal depth limit reached"; reasons.add(edge.reason); return null; }
    try {
      if (item.ancestors.includes(target) || item.file === target) { edge.status = "cycle"; throw new Error("local reference cycle detected"); }
      const readStatus = await read(target,kind); edge.status = "collected";
      if (readStatus === "large-staged") edge.analysis = state.largeHeuristicsRequested ? "pending-large-worker" : "collected-for-large-input-analysis";
      return target;
    } catch (error) {
      signal?.throwIfAborted();
      const safeReasons = new Set(["shared source budget exhausted", "local source is oversized", "path contains a link or special file",
        "source path changed before read", "local source changed during read", "binary local source is unsupported", "local reference cycle detected", "large entrypoint source budget exhausted", "hard-linked large entrypoint is not inspected", "hard-linked local source is not inspected", "Dual workflow/action metadata role is unresolved"]);
      edge.reason = error.code === "ENOENT" ? "local target is missing" : safeReasons.has(error.message) ? error.message : "local target could not be safely inspected";
      reasons.add(`${item.file}:${ref.line}: ${edge.reason}`); state.skippedFiles++;
      return null;
    }
  }
  // A selected action repository is a useful root even without a workflow.
  // Ambiguous metadata, links or unsafe reads are retained as coverage gaps.
  const rootCandidates = []; let unsafeRoot = false;
  for (const file of ["action.yml","action.yaml"]) {
    try { await regular(file); rootCandidates.push(file); }
    catch (error) { signal?.throwIfAborted(); if (error.code !== "ENOENT") unsafeRoot = true; }
  }
  if (unsafeRoot || rootCandidates.length > 1) {
    const reason = "Root action metadata is ambiguous or not a regular captured file";
    references.push({file:"ACTION_ROOT",line:1,kind:"action-root",status:"omitted",reason}); work++; reasons.add(reason); state.skippedFiles += Math.max(1,rootCandidates.length);
  } else if (rootCandidates.length === 1) {
    const file=rootCandidates[0], edge={file:"ACTION_ROOT",line:1,target:file,kind:"action-root",status:"omitted"}; references.push(edge); work++;
    try {
      await read(file,"action"); edge.status="collected";
      reasons.delete("No .github/workflows directory found"); reasons.delete("No workflow source files were inspected");
    } catch (error) {
      signal?.throwIfAborted(); edge.reason="Root action metadata could not be inspected within source bounds"; reasons.add(edge.reason); state.skippedFiles++;
    }
  } else if(state.sourceContext==="action-repository") {
    const reason="Root action metadata is required in action-repository context";
    references.push({file:"ACTION_ROOT",line:1,kind:"action-root",status:"omitted",reason});work++;reasons.add(reason);state.skippedFiles++;
  }
  queue.push(...Object.keys(sourceFiles).filter(isYaml).map(file => ({file,role:state.metadataRoles.get(file),depth:0,ancestors:[]})));
  for (let cursor = 0; cursor < queue.length; cursor++) {
    signal?.throwIfAborted();
    const item = queue[cursor];
    if (visited.has(item.file)) continue;
    visited.add(item.file);
    const parseReasons = new Set();
    const mappingHeaders = [];
    const declarations = yamlDeclarations(item.file, sourceFiles[item.file], parseReasons, mappingHeaders);
    for (const reason of parseReasons) reasons.add(reason);
    const metadata=item.role==="action",fields=metadata?runtimeDeclarations(declarations):[];
    const using=fields.filter(ref=>ref.key==="using"),runtime=using.length===1?using[0].value:null;
    for (const ref of declarations) {
      signal?.throwIfAborted();
      const job=item.role==="workflow"&&isJob(ref.ancestors);
      if (ref.key !== "uses" || ref.multiline || !(job||executableStep(ref.ancestors,runtime,item.role)) || !ref.value.startsWith("./")) continue;
      if (work >= limits.maxLocalReferences) { reasons.add("local reference limit reached"); break; }
      if(state.sourceContext==="action-repository") {
        work++;state.workspaceRelativeReferencesUnresolved++;state.skippedFiles++;
        const reason="Composite local uses references are caller-workspace-relative and unresolved in action-repository context";
        references.push({file:item.file,line:ref.line,kind:"workspace-relative-action",status:"unresolved",reason,
          referenceSha256:require("node:crypto").createHash("sha256").update(ref.value).digest("hex")});
        reasons.add(reason);continue;
      }
      let target;
      try {
        const relative = resolveLiteral("", ref.value);
        if (job) {
          if (!/^\.github\/workflows\/[^/]+\.ya?ml$/i.test(relative)) throw new Error("local reusable workflow must be inside .github/workflows");
          target = relative;
        } else {
          await regular(relative, "directory");
          const candidates = [path.posix.join(relative, "action.yml"), path.posix.join(relative, "action.yaml")];
          const present = [];
          for (const candidate of candidates) {
            try { await regular(candidate); present.push(candidate); }
            catch (error) { if (error.code !== "ENOENT") throw error; }
          }
          if (present.length !== 1) throw new Error("local action needs exactly one action.yml or action.yaml");
          target = present[0];
        }
      } catch (error) {
        signal?.throwIfAborted();
        work++; references.push({ file: item.file, line: ref.line, status: "omitted", reason: "unsafe, missing or ambiguous local action/workflow path" });
        reasons.add(`${item.file}:${ref.line}: unsafe, missing or ambiguous local action/workflow path`); state.skippedFiles++; continue;
      }
      if (await collect(ref, target, job ? "workflow" : "action", item)) queue.push({ file: target, role:job?"workflow":"action", depth: item.depth + 1, ancestors: [...item.ancestors, item.file] });
    }
    if (item.role === "workflow" && state.sourceContext === "workspace") {
      for (const helper of require("./actions-workspace-scripts").workflowWorkspaceHelpers(sourceFiles[item.file])) {
        await collect(helper, helper.target, "workflow-context-script", item);
        reasons.add(`${item.file}:${helper.line}: Possible workflow workspace script context only; adapter execution, checkout identity, conditions, imports and runtime bytes are unresolved. This is not an executable edge or typed-input/shell-stage guarantee`);
      }
    }
    if (!metadata) continue;
    if (using.length !== 1) { reasons.add(`${item.file}: action runtime is missing or ambiguous`); continue; }
    if (/^node(?:12|16|20|24)$/.test(using[0].value)) {
      const mains = fields.filter(ref => ref.key === "main");
      if (mains.length !== 1) reasons.add(`${item.file}: JavaScript main entrypoint is missing or ambiguous`);
      for (const ref of fields.filter(ref => ["main", "pre", "post"].includes(ref.key))) {
        let target;
        try {
          target = resolveLiteral(path.posix.dirname(item.file), ref.value);
          if (!/\.(?:[cm]?js)$/i.test(target)) throw new Error();
        } catch { reasons.add(`${item.file}:${ref.line}: JavaScript entrypoint is not a supported literal path`); continue; }
        await collect(ref, target, "javascript", item);
      }
      reasons.add(`${item.file}: JavaScript imports, dependencies and runtime behavior are not fully resolved`);
    } else if (using[0].value === "docker") {
      const images = fields.filter(ref => ref.key === "image");
      if (images.length !== 1) { reasons.add(`${item.file}: Docker image declaration is missing or ambiguous`); continue; }
      const ref = images[0];
      if (ref.value.startsWith("docker://")) { reasons.add(`${item.file}: remote Docker image contents were not inspected`); continue; }
      let target;
      try { target = resolveLiteral(path.posix.dirname(item.file), ref.value); if (!/(?:^|\/)(?:[^/]+\.)?Dockerfile$/i.test(target)) throw new Error(); }
      catch { reasons.add(`${item.file}:${ref.line}: Dockerfile path is not a supported literal path`); continue; }
      await collect(ref, target, "dockerfile", item);
      reasons.add(`${item.file}: Docker build context, base images and Dockerfile commands were not resolved or executed`);
    } else if (using[0].value === "composite") {
      const compositeGrammar = require("./actions-composite-scripts");
      const pathSteps = compositeGrammar.classifyCompositePathSteps(declarations, mappingHeaders, {
        mappingComplete: parseReasons.size === 0,
        safeActionDirectory: /^[A-Za-z0-9._/-]+$/.test(path.posix.dirname(item.file))
      });
      const contextSteps = compositeGrammar.classifyCompositePathSteps(declarations, mappingHeaders, {
        mappingComplete: parseReasons.size === 0,
        safeActionDirectory: /^[A-Za-z0-9._/-]+$/.test(path.posix.dirname(item.file)),
        sourceContextOnly: true
      });
      const stepFields=new Map();
      for(const field of declarations)if(field.stepLine!==undefined&&field.ancestors[0]==="runs"&&
          (isStep(field.ancestors)||(field.ancestors.length===3&&field.ancestors[1]==="steps"&&field.ancestors[2]==="env"))) {
        if(!stepFields.has(field.stepLine))stepFields.set(field.stepLine,[]);
        stepFields.get(field.stepLine).push(field);
      }
      for (const ref of declarations.filter(ref=>ref.key==="run"&&isStep(ref.ancestors))) {
        if (work >= limits.maxLocalReferences) { reasons.add("local reference limit reached"); break; }
        const step=stepFields.get(ref.stepLine)||[];
        const shells=step.filter(field=>field.key==="shell"&&isStep(field.ancestors)&&!field.multiline);
        const uniqueRun=step.filter(field=>field.key==="run"&&isStep(field.ancestors)).length===1;
        const dynamicEnv=step.some(field=>field.key==="env"&&isStep(field.ancestors));
        const safeActionDirectory=/^[A-Za-z0-9._/-]+$/.test(path.posix.dirname(item.file));
        const overrides=step.filter(field=>field.ancestors.includes("env")&&["GITHUB_ACTION_PATH","BASH_ENV","ENV","PATH"].includes(field.key));
        const anchorOverride=overrides.some(field=>field.key!=="GITHUB_ACTION_PATH"||field.multiline||!/^\$\{\{[ \t]*github\.action_path[ \t]*\}\}$/.test(field.value));
        const pathStep=pathSteps.get(ref.line);
        const explicit=compositeGrammar.classifyCompositeScripts(ref.value,shells.length===1?shells[0].value:null,{mappingComplete:parseReasons.size===0&&uniqueRun&&!dynamicEnv&&safeActionDirectory&&(!ref.multiline||ref.blockStyle==="|"),anchorOverride});
        const parsed=pathStep?.status==="resolved"?pathStep:explicit.status==="resolved"?explicit:contextSteps.get(ref.line)||pathStep||explicit;
        if(parsed.status==="not-referenced")continue;
        if(parsed.status!=="resolved") {
          work++; references.push({file:item.file,line:ref.line,kind:"composite-script",status:"omitted",reason:parsed.reason,
            referenceSha256:require("node:crypto").createHash("sha256").update(ref.value).digest("hex")});
          reasons.add(`${item.file}:${ref.line}: ${parsed.reason}`); state.skippedFiles++; continue;
        }
        for(const script of parsed.references) {
          if(work>=limits.maxLocalReferences){reasons.add("local reference limit reached");break;}
          const target=resolveLiteral(path.posix.dirname(item.file),script.target);
          const collected=await collect(ref,target,script.possibleSourceContext?"composite-context-script":script.runtimeJavaScript?"composite-node":"composite-script",item);
          const edge=references[references.length-1];
          if(edge&&edge.target===target)edge.interpreter=script.interpreter;
          if(edge&&script.conditionalPath) {
            edge.sourceDiscovery = "conditional-next-step-action-path";
            edge.pathSetupLine = script.pathSetupLine;
            reasons.add(`${item.file}:${ref.line}: Conditional next-step GITHUB_PATH source candidate only; PATH availability, command selection, step success and execution are not established`);
          }
          if(edge&&script.possibleSourceContext) {
            edge.sourceDiscovery = "possible-action-path-context";
            edge.pathSetupLine = script.pathSetupLine;
            edge.consumerLine = ref.line;
            edge.interveningEffectsUnresolved = true;
            reasons.add(`${item.file}:${ref.line}: Possible action-path source context only; intervening shell, PATH, environment and filesystem effects are unresolved. Surrounding actions, conditions and consumer metadata are unmodeled; captured bytes are a local snapshot, not verified runtime bytes. This file is not a resolved executable, runtime edge or verified command selection`);
          }
          if(collected)reasons.add(`${item.file}: Composite script imports, interpreter behavior and runtime effects are not fully resolved`);
        }
      }
    } else reasons.add(`${item.file}: unsupported action runtime declaration`);
  }
  const graph = new Map();
  for (const edge of references.filter(edge => edge.status === "collected" && ["action", "workflow"].includes(edge.kind))) {
    if (!graph.has(edge.file)) graph.set(edge.file, []);
    graph.get(edge.file).push(edge.target);
  }
  // Reusable workflows are also initial roots, so queue de-duplication alone
  // cannot identify their cycles. Analyze the bounded collected edge graph.
  const done = new Set();
  function cycle(file, active) {
    if (active.has(file)) { reasons.add(`Local reference cycle detected: ${file}`); return; }
    if (done.has(file)) return;
    const next = new Set(active); next.add(file);
    for (const target of graph.get(file) || []) cycle(target, next);
    done.add(file);
  }
  for (const file of graph.keys()) cycle(file, new Set());
  for (const edge of references) {
    if (edge.status !== "collected" && edge.target) {
      edge.targetSha256 = require("node:crypto").createHash("sha256").update(edge.target).digest("hex");
      delete edge.target;
    }
  }
  state.reasons = [...reasons];
  return references;
}

async function scanGithubActions(projectPath, options = {}) {
  const sourceContext=options.sourceContext===undefined?"workspace":options.sourceContext;
  if(!["workspace","action-repository"].includes(sourceContext))throw new Error("Actions sourceContext must be workspace or action-repository");
  if (![undefined, "preview", "live"].includes(options.jevReview)) throw new Error("jevReview must be preview or live");
  if (options.inspectLargeInputFlows !== undefined && typeof options.inspectLargeInputFlows !== "boolean") throw new Error("inspectLargeInputFlows must be a boolean");
  const inspectLargeInputFlows=options.inspectLargeInputFlows===true;
  if (options.inspectLargeEntrypoints !== undefined && typeof options.inspectLargeEntrypoints !== "boolean") throw new Error("inspectLargeEntrypoints must be a boolean");
  if ((options.expectedGitRevision === undefined) !== (options.gitObjectProof === undefined)) throw new Error("Actions Git verification requires both expectedGitRevision and gitObjectProof");
  if (options.expectedGitRevision !== undefined && (typeof options.expectedGitRevision !== "string" || !/^[a-f0-9]{40}$/.test(options.expectedGitRevision))) throw new Error("Actions expectedGitRevision must be a full lowercase Git SHA-1");
  if (options.largeEntrypointOptions !== undefined && options.inspectLargeEntrypoints !== true) throw new Error("largeEntrypointOptions requires inspectLargeEntrypoints");
  if ((options.expectedActionGitRevision === undefined) !== (options.actionGitObjectProof === undefined)) throw new Error("Actions selected-source verification requires both expectedActionGitRevision and actionGitObjectProof");
  const expectedGitRevision = options.expectedGitRevision;
  const allSourceProof = options.gitObjectProof === undefined ? null : require("./git-object-proof").prepareGitObjectProof({ expectedRevision:expectedGitRevision,proof:options.gitObjectProof }).proof;
  const expectedActionGitRevision = options.expectedActionGitRevision;
  const actionProof = options.actionGitObjectProof === undefined ? null : require("./git-object-proof").prepareGitObjectProof({ expectedRevision: expectedActionGitRevision, proof: options.actionGitObjectProof }).proof;
  const inspectLargeEntrypoints=options.inspectLargeEntrypoints===true;
  const largeLimits = (inspectLargeEntrypoints||inspectLargeInputFlows) ? require("./actions-large-entrypoints").largeOptions(options.largeEntrypointOptions) : null;
  const limits = { ...DEFAULT_LIMITS };
  for (const key of Object.keys(limits)) if (options[key] !== undefined) {
    if (!Number.isSafeInteger(options[key]) || options[key] < 1 || options[key] > limits[key]) throw new Error(`${key} must be a positive integer within the scanner limit`);
    limits[key] = options[key];
  }
  options.signal?.throwIfAborted();
  const requested = path.resolve(projectPath);
  if (!(await fs.lstat(requested)).isDirectory()) throw new Error("Project root must be a real directory, not a symlink");
  const root = await fs.realpath(requested);
  if (options.expectedRootPath !== undefined && root !== options.expectedRootPath) throw new Error("Canonical source root changed before collection");
  const sourceFiles = Object.create(null), reasons = [];
  let totalBytes = 0, skippedFiles = 0;
  const workflows = path.join(root, ".github", "workflows");
  if(sourceContext==="workspace")try {
    for (const directory of [path.join(root, ".github"), workflows]) {
      if (!(await fs.lstat(directory)).isDirectory()) throw new Error("Workflow directory must not be a symlink or special file");
    }
    const directory = await fs.opendir(workflows);
    let entries = 0;
    try {
      for await (const entry of directory) {
        options.signal?.throwIfAborted();
        if (++entries > 1000) { reasons.push("Workflow directory inventory limit reached"); break; }
        if (!/\.ya?ml$/i.test(entry.name)) continue;
        if (/[\x00-\x1f\x7f-\x9f]/.test(entry.name)) { reasons.push("Workflow names with control characters are outside the supported path subset"); skippedFiles++; continue; }
        const file = `.github/workflows/${entry.name}`;
        if (!entry.isFile()) { reasons.push(`${file}: links and special files are not inspected`); skippedFiles++; continue; }
        if (Object.keys(sourceFiles).length >= limits.maxFiles || totalBytes >= limits.maxTotalBytes) { reasons.push("Workflow source budget exhausted"); skippedFiles++; continue; }
        const absolute = path.join(workflows, entry.name), named = await fs.lstat(absolute);
        if (!named.isFile() || named.nlink !== 1) { reasons.push(`${file}: linked or non-regular workflow was omitted`); skippedFiles++; continue; }
        const handle = await fs.open(absolute, constants.O_RDONLY | (constants.O_NOFOLLOW || 0) | (constants.O_NONBLOCK || 0));
        try {
          const stat = await handle.stat(), current = await fs.lstat(absolute);
          if (!stat.isFile() || stat.nlink !== 1 || !current.isFile() || current.nlink !== 1 ||
              named.dev !== stat.dev || named.ino !== stat.ino || named.size !== stat.size || named.mtimeMs !== stat.mtimeMs || named.ctimeMs !== stat.ctimeMs ||
              current.dev !== stat.dev || current.ino !== stat.ino || current.size !== stat.size || current.mtimeMs !== stat.mtimeMs || current.ctimeMs !== stat.ctimeMs ||
              await fs.realpath(absolute) !== absolute) { reasons.push(`${file}: source traversed a link or changed during collection`); skippedFiles++; continue; }
          const cap = Math.min(limits.maxFileBytes, limits.maxTotalBytes - totalBytes);
          if (stat.size > cap) { reasons.push(`${file}: oversized or non-regular workflow was omitted`); skippedFiles++; continue; }
          const buffer = Buffer.alloc(cap + 1);
          let read = 0;
          while (read < buffer.length) { options.signal?.throwIfAborted(); const chunk = await handle.read(buffer, read, Math.min(64 * 1024, buffer.length - read), read); if (!chunk.bytesRead) break; read += chunk.bytesRead; }
          const after = await handle.stat(), final = await fs.lstat(absolute);
          if (!after.isFile() || after.nlink !== 1 || !final.isFile() || final.nlink !== 1 ||
              after.dev !== stat.dev || after.ino !== stat.ino || after.size !== stat.size || after.mtimeMs !== stat.mtimeMs || after.ctimeMs !== stat.ctimeMs ||
              final.dev !== after.dev || final.ino !== after.ino || final.size !== after.size || final.mtimeMs !== after.mtimeMs || final.ctimeMs !== after.ctimeMs ||
              await fs.realpath(absolute) !== absolute) { reasons.push(`${file}: workflow changed during collection`); skippedFiles++; continue; }
          if (read > cap || read !== stat.size) { reasons.push(`${file}: workflow changed or exceeded budget while reading`); skippedFiles++; continue; }
          try { sourceFiles[file] = decodeOriginalSourceUtf8(buffer.subarray(0, read)); }
          catch { reasons.push(`${file}: workflow is not valid UTF-8`); skippedFiles++; continue; }
          totalBytes += read;
        } finally { await handle.close(); }
      }
    } finally { await directory.close().catch(() => {}); }
  } catch (error) {
    if (options.signal?.aborted) throw error;
    // Missing workflows and filesystem failures are explicit scan limitations.
    reasons.push(error.code === "ENOENT" ? "No .github/workflows directory found" : "Workflow directory or file could not be read safely");
  }
  if (sourceContext==="workspace"&&!Object.keys(sourceFiles).length) reasons.push("No workflow source files were inspected");
  const state = { totalBytes, skippedFiles, reasons, sourceContext, workspaceRelativeReferencesUnresolved:0, runtimeFiles: new Set(), metadataRoles:new Map(Object.keys(sourceFiles).filter(isWorkflow).map(file=>[file,"workflow"])), largeLimits,largeHeuristicsRequested:inspectLargeEntrypoints, largeSourceFiles: Object.create(null), largeBytes: 0, largeEntries: [], completeSourceFiles:new Set(Object.keys(sourceFiles)), truncatedSourceFiles:new Set(), ambiguousMetadataFiles:new Set(), inputModuleSources:new Map() };
  const localReferences = await collectLocalActions(root, sourceFiles, limits, state, options.signal);
  // Each proof has an independent pin/selected set. Intermediate tokens are
  // private and never establish final caller origins or public success.
  const inputBindings = require("./actions-input-bindings"), git = require("./git-object-proof");
  const capture = { sourceFiles:Object.assign(Object.create(null),sourceFiles,state.largeSourceFiles), metadataRoles:state.metadataRoles,
    runtimeReferences:localReferences, localReferences, moduleSources:state.inputModuleSources, completeSourceFiles:state.completeSourceFiles,
    truncatedSourceFiles:state.truncatedSourceFiles, ambiguousMetadataFiles:state.ambiguousMetadataFiles, sourceContext,inspectLargeInputFlows,largeInputFlowFiles:new Set(inspectLargeInputFlows?Object.keys(state.largeSourceFiles):[]),capturedLargeFiles:new Set(Object.keys(state.largeSourceFiles)) };
  let verifiedActionGitResult, verifiedAllSourceResult, actionInputIntegrity;
  const verifyBatch = allSourceProof || actionProof ? () => {
    if (allSourceProof) verifiedAllSourceResult = git.verifyGitObjectProof({expectedRevision:expectedGitRevision,proof:allSourceProof,
      selectedSources:Object.assign(Object.create(null),capture.sourceFiles,Object.fromEntries(capture.moduleSources))});
    if (actionProof) {
      const selectedSources=inputBindings.selectedActionSources(capture);
      const runtime=localReferences.filter(ref=>["javascript","composite-node"].includes(ref.kind)&&ref.status==="collected"&&Object.hasOwn(selectedSources,ref.target));
      if (!runtime.length) { const error=new Error("ACTIONS_INPUT_EMPTY_JS_SELECTION");error.code=error.message;throw error; }
      verifiedActionGitResult=git.verifyGitObjectProof({expectedRevision:expectedActionGitRevision,proof:actionProof,selectedSources});
    }
    // Runtime A governs its package namespace when both proofs are supplied.
    return verifiedActionGitResult || verifiedAllSourceResult;
  } : undefined;
  const inputDeadline=Date.now()+require("./actions-input-flows").LIMITS.timeoutMs;
  let modules;
  try { modules=await require("./actions-input-modules").collectActionInputModules(root,capture,{limits,signal:options.signal,deadline:inputDeadline,verifyBatch}); }
  catch(error) {
    if (options.signal?.aborted || !["ACTIONS_INPUT_TIMEOUT","ACTIONS_INPUT_SNAPSHOT_BUDGET"].includes(error.code)) throw error;
    modules={moduleReferences:[],moduleFormats:[],gaps:[{kind:"collection-budget"}],discoveryAstNodes:200000};
    state.reasons.push("Actions input discovery exceeded its supported resource bounds");
  }
  Object.assign(modules,require("./actions-input-modules").moduleCaptureMetrics(capture));
  if (verifyBatch) verifyBatch(); // Exact final set, never a reusable prefix token.
  const gitObjectIntegrity=verifiedAllSourceResult?{requested:true,...verifiedAllSourceResult}:null;
  if (verifiedActionGitResult) {
    const selectedSources=inputBindings.selectedActionSources(capture);
    const metadata=new Set([...state.metadataRoles].filter(([,role])=>role==="action").map(([file])=>file).filter(file=>Object.hasOwn(selectedSources,file)));
    const runtime=new Set(localReferences.filter(ref=>["javascript","composite-node"].includes(ref.kind)&&ref.status==="collected"&&Object.hasOwn(selectedSources,ref.target)&&!metadata.has(ref.target)).map(ref=>ref.target));
    actionInputIntegrity=inputBindings.publicActionInputIntegrity({requested:true,...verifiedActionGitResult,metadataFiles:metadata.size,runtimeFiles:runtime.size,importFiles:Object.keys(selectedSources).length-metadata.size-runtime.size});
  }
  const textOnlySourceFiles=new Set([...capture.moduleSources.keys()].filter(file=>!Object.hasOwn(capture.sourceFiles,file)));
  const contextOnlyTargets=new Set(localReferences.filter(ref=>["composite-context-script","workflow-context-script"].includes(ref.kind)&&ref.status==="collected").map(ref=>ref.target));
  // Decide from the complete edge set, not traversal order. An independently
  // supported explicit reference retains its existing analysis role.
  for(const ref of localReferences)if(ref.status==="collected"&&!["composite-context-script","workflow-context-script"].includes(ref.kind))contextOnlyTargets.delete(ref.target);
  for(const file of contextOnlyTargets)textOnlySourceFiles.add(file);
  for (const [file,text] of capture.moduleSources) if (!Object.hasOwn(sourceFiles,file)&&!Object.hasOwn(state.largeSourceFiles,file)) { sourceFiles[file]=text;state.totalBytes+=Buffer.byteLength(text); }
  let actionInputContext;
  try { actionInputContext=inputBindings.createCollectedActionContext({...capture,verifiedActionGitResult,moduleReferences:modules.moduleReferences,moduleFormats:modules.moduleFormats,collectionGaps:modules.gaps,discoveryAstNodes:modules.discoveryAstNodes,largeInputFlowFiles:capture.largeInputFlowFiles}); }
  catch(error) { if (typeof error.code!=="string" || !error.code.startsWith("ACTIONS_INPUT_") || actionProof)throw error; state.reasons.push("Actions input context could not be established within supported bounds"); }
  let largeInspection;
  if (inspectLargeEntrypoints) {
    largeInspection = await require("./actions-large-entrypoints").inspectLargeSources(state.largeSourceFiles,{limits:largeLimits,signal:options.signal});
    const completed = largeInspection.status === "completed";
    for (const entry of state.largeEntries) entry.status = completed ? "heuristics-completed" : "not-inspected";
    for (const edge of localReferences.filter(edge=>edge.analysis==="pending-large-worker")) {
      if (completed) edge.analysis = "large-static-heuristics";
      else {
        edge.status = "omitted"; edge.reason = "large entrypoint worker did not complete within resource bounds";
        edge.targetSha256 = require("node:crypto").createHash("sha256").update(edge.target).digest("hex"); delete edge.target;
        state.skippedFiles++;
      }
    }
    if (!completed && state.largeEntries.length) state.reasons.push("Large JavaScript entrypoint inspection did not complete within resource bounds");
  }
  const result = inspectGithubActions(sourceFiles, { complete: false, scannedFiles: Object.keys(sourceFiles).length, skippedFiles: state.skippedFiles, scannedBytes: state.totalBytes, reasons: state.reasons, runtimeFiles:[...state.runtimeFiles],
    sourceContext,workspaceRelativeReferencesUnresolved:state.workspaceRelativeReferencesUnresolved,sourceLimits:{...limits},
    actionFiles:[...state.metadataRoles].filter(([,role])=>role==="action").map(([file])=>file),workflowFiles:[...state.metadataRoles].filter(([,role])=>role==="workflow").map(([file])=>file),localReferences,
    ...(gitObjectIntegrity ? { gitObjectIntegrity } : {}), ...(actionInputIntegrity ? { actionInputIntegrity } : {}) }, {textOnlySourceFiles});
  if (inspectLargeEntrypoints) {
    const completed = largeInspection.status === "completed";
    result.sourceCoverage.largeEntrypoints = { requested:true, limits:largeLimits, status:largeInspection.status,
      stagedFiles:state.largeEntries.length, stagedBytes:state.largeBytes, inspectedFiles:completed?state.largeEntries.length:0,
      inspectedBytes:completed?state.largeBytes:0, analysisScope:"bounded-text-and-js-heuristics-with-existing-flow-budgets", entries:state.largeEntries };
    if (completed) {
      Object.assign(sourceFiles,state.largeSourceFiles);
      result.sourceCoverage.scannedFiles += state.largeEntries.length;
      result.sourceCoverage.scannedBytes += state.largeBytes;
      result.sourceCoverage.runtimeFiles.push(...Object.keys(state.largeSourceFiles));
      const seen = new Set(result.report.findings.map(f=>JSON.stringify([f.file,f.category,f.snippet])));
      for (const f of largeInspection.findings) {
        if (["missing-package-json","missing-metadata","incomplete-source-scan"].includes(f.category)) continue;
        const key=JSON.stringify([f.file,f.category,f.snippet]);
        if (!seen.has(key)) { result.report.findings.push(f); seen.add(key); }
      }
      result.counts.collectedFiles += state.largeEntries.length;
    }
    result.report.verdict = decideVerdict(result.report.findings,normalizeEvidence({sourceFiles,sourceCoverage:result.sourceCoverage,ecosystem:"GitHubActions"}));
    result.report.riskBands = computeRiskBands(result.report.findings);
    result.report.summary = `Experimental GitHub Actions scan: ${result.report.verdict.toUpperCase()}; large-entrypoint mode ${largeInspection.status}. Runtime behavior and references require review.`;
    result.assessment.authorization = authorizationFor(result.report,{sourceCoverage:result.sourceCoverage});
  }
  if(inspectLargeInputFlows)for(const[file,text]of Object.entries(state.largeSourceFiles)) {
    if(!Object.hasOwn(sourceFiles,file)){sourceFiles[file]=text;result.sourceCoverage.scannedFiles++;result.sourceCoverage.scannedBytes+=Buffer.byteLength(text);result.counts.collectedFiles++;}
    if(!result.sourceCoverage.runtimeFiles.includes(file))result.sourceCoverage.runtimeFiles.push(file);
  }
  const inputFlowModule=require("./actions-input-flows");
  const inputInspection=actionInputContext?await inputFlowModule.analyzeActionInputFlows(actionInputContext,{signal:options.signal,deadline:inputDeadline}):{status:"context-unavailable"};
  const flowResult=inputInspection.status==="completed"?inputInspection.result:null;
  const flowCoverage=inputFlowModule.publicActionInputFlowCoverage({...flowResult?.coverage,status:inputInspection.status,discoveryAstNodes:modules.discoveryAstNodes,
    discoveryParseNotAttempted:modules.discoveryParseNotAttempted,discoverySyntaxErrors:modules.discoverySyntaxErrors,capturedImportFiles:state.inputModuleSources.size,capturedImportBytes:modules.capturedBytes,importMembershipScope:modules.importMembershipScope,normalReadFiles:modules.normalReadFiles,normalReadBytes:modules.normalReadBytes,cachedNormalModuleFiles:modules.cachedNormalModuleFiles,cachedNormalModuleBytes:modules.cachedNormalModuleBytes,cachedLargeModuleFiles:modules.cachedLargeModuleFiles,cachedLargeModuleBytes:modules.cachedLargeModuleBytes,collectionGapCounts:inputFlowModule.collectionGapCounts(modules.gaps)});
  result.sourceCoverage.actionInputFlows=flowCoverage;
  if(inspectLargeInputFlows)result.sourceCoverage.largeInputFlows=require("./actions-large-input-flows").publicLargeInputFlowCoverage({requested:true,stagedFiles:state.largeEntries.length,stagedBytes:state.largeBytes,parsedFiles:flowResult?.coverage.largeFilesParsed,parsedBytes:flowResult?.coverage.largeBytesParsed});
  if (flowResult) for (const fact of flowResult.facts || []) {
    // Only the trusted worker reached through the opaque registered context
    // produces these fixed conditional facts. Serialized coverage is not input.
    if (!Object.hasOwn(sourceFiles,fact.file) || !Number.isSafeInteger(fact.line) || fact.line<1 || !["shell-command","executable-path","interpreter-code","request-body"].includes(fact.sinkRole) || !["event-untrusted","secret-context","unknown","caller-unknown"].includes(fact.originKind) || !["main","pre","post"].includes(fact.lifecycle) || fact.flow!=="may" || ![fact.inputHash,fact.bindingSha256,fact.metadataSHA256].every(value=>typeof value==="string"&&/^[a-f0-9]{64}$/.test(value))) continue;
    const rationale="This bounded contextual source model links a declared Actions input read to a supported "+fact.sinkRole+" argument under the captured binding, branch, import and mutation subset. The origin class is "+fact.originKind+"; caller-unknown/unknown are not claims of attacker control or secret availability. This is a conditional may-flow under ordinary unmodified runtime/builtin bindings. Configured workflow expressions are not actual values; checkout success, environment/startup state, external dependency behavior, request completion and execution are unverified. Review the argument role; this fact alone does not authorize BLOCK or installation.";
    result.report.findings.push(finding(fact.file,fact.line,"actions-declared-input-flow",rationale,
      `Supported input may-flow; sink ${fact.sinkRole}; origin ${fact.originKind}; lifecycle ${fact.lifecycle}; input identifier SHA-256 ${fact.inputHash}; binding SHA-256 ${fact.bindingSha256}; metadata SHA-256 ${fact.metadataSHA256}; source read line ${fact.sourceLine}`));
  }
  if (flowResult?.facts?.length) {
    result.report.verdict=decideVerdict(result.report.findings,normalizeEvidence({sourceFiles,sourceCoverage:result.sourceCoverage,ecosystem:"GitHubActions"}));
    result.report.riskBands=computeRiskBands(result.report.findings);
    result.report.summary=`Experimental GitHub Actions scan: ${result.report.verdict.toUpperCase()}; conditional declared-input source flows and runtime behavior require review.`;
    result.assessment.authorization=authorizationFor(result.report,{sourceCoverage:result.sourceCoverage});
  }
  if (actionInputContext) inputBindings.rememberActionInputContext(result,actionInputContext);
  if (options.jevReview) {
    const { reviewWithJev } = require("./jev-review");
    result.jevReview = await reviewWithJev({ sourceFiles, sourceCoverage: result.sourceCoverage }, result.report,
      { ...options.jevOptions, dryRun: options.jevReview === "preview", signal: options.signal });
  }
  return result;
}

module.exports = { scanGithubActions, inspectGithubActions, DEFAULT_LIMITS, publicActionsContextCoverage };
