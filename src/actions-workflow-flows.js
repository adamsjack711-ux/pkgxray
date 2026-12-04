"use strict";

// A bounded configuration request graph, not a YAML or Actions interpreter.
// Never resolve a checkout, read a requested script, or infer its source bytes.
const crypto = require("node:crypto");
const LIMITS = Object.freeze({ maxFiles: 100, maxFileBytes: 256 * 1024, maxTotalBytes: 4 * 1024 * 1024, maxJobs: 64, maxSteps: 256, maxNodes: 2000, maxDepth: 32, maxFacts: 256 });
const GAPS = ["yaml-subset", "unsupported-event", "job-context", "permission-context", "step-context", "checkout-context", "command-context", "different-workspace-path", "unknown-step", "budget"];
const PERMISSIONS = new Set("actions artifact-metadata attestations checks code-quality contents copilot-requests deployments discussions issues packages pages pull-requests security-events statuses id-token vulnerability-alerts".split(" "));
function stop(code) { const error = new Error(code); error.flowCode = code; throw error; }
const hash = value => crypto.createHash("sha256").update(value).digest("hex");
function scalar(raw, key) {
  raw = raw.trim();
  if (key === "permissions" && /^\{\}(?:\s+#.*)?$/.test(raw)) return "{}";
  if (!raw || /^[>|[\]{}&*!]/.test(raw)) stop("yaml-subset");
  if (raw[0] === '"') { const m = /^"(?:[^"\\]|\\.)*"/.exec(raw); if (!m || !/^\s*(?:#.*)?$/.test(raw.slice(m[0].length))) stop("yaml-subset"); try { return JSON.parse(m[0]); } catch { stop("yaml-subset"); } }
  if (raw[0] === "'") { const m = /^'(?:[^']|'')*'/.exec(raw); if (!m || !/^\s*(?:#.*)?$/.test(raw.slice(m[0].length))) stop("yaml-subset"); return m[0].slice(1, -1).replace(/''/g, "'"); }
  // Quoted/comment data cannot create mappings; unsupported YAML constructs do
  // not get interpreted as strings and accidentally establish graph ownership.
  const value = raw.replace(/\s+#.*$/, "").trim();
  if (/^(?:[&*!]|---$|\.\.\.$)/.test(value) || /:\s/.test(value)) stop("yaml-subset");
  return value;
}
// The context reader may skip a small flow sequence as opaque data. It never
// returns array elements as scalars, events, bindings or structural ownership.
function opaqueSequenceAtoms(raw) {
  if (raw.length > 2048) stop("budget");
  let at = 1, atoms = 0;
  const whitespace = () => { while (/[ \t]/.test(raw[at] || "\n")) at++; };
  whitespace();
  if (raw[at] !== "]") {
    while (at < raw.length) {
      const rest = raw.slice(at);
      const match = rest[0] === '"' ? /^"(?:[^"\\]|\\.)*"/.exec(rest) : rest[0] === "'" ? /^'(?:[^']|'')*'/.exec(rest) : /^[A-Za-z0-9_./-]+/.exec(rest);
      if (!match || match[0].length > 256 || ["---", "..."].includes(match[0])) stop("yaml-subset");
      if (rest[0] === '"' || rest[0] === "'") scalar(match[0], "");
      if (++atoms > 64) stop("budget");
      at += match[0].length; whitespace();
      if (raw[at] === "]") break;
      if (raw[at++] !== ",") stop("yaml-subset");
      whitespace();
      if (raw[at] === "]") stop("yaml-subset");
    }
  }
  if (raw[at++] !== "]" || !/^(?:[ \t]+#.*|[ \t]*)$/.test(raw.slice(at))) stop("yaml-subset");
  return atoms;
}
function parse(text, contextOnly = false) {
  if (/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u2028\u2029\ufeff]|\r(?!\n)|[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/u.test(text)) stop("yaml-subset");
  const lines = text.split(/\r?\n/), tokens = []; let count = 0;
  for (let at = 0; at < lines.length; at++) {
    const line = lines[at]; if (/^\s*(?:#.*)?$/.test(line)) continue;
    if (/^ *\t/.test(line)) stop("yaml-subset");
    const m = /^( *)(- )?(?:([A-Za-z_][A-Za-z0-9_-]*)|'([^']+)'|"([^"\\]+)")\s*:\s*(.*)$/.exec(line);
    if (!m && contextOnly) {
      const item = /^( *)- (.+)$/.exec(line);
      if (!item) stop("yaml-subset");
      if (++count > LIMITS.maxNodes || item[2].length > 256) stop("budget");
      if (/^[-?:](?:$|[ \t])/.test(item[2].trimStart())) stop("yaml-subset");
      scalar(item[2], "");
      // A scalar list item is opaque context, never a mapping field or value
      // that can establish a job, step, script or source binding.
      tokens.push({ indent: item[1].length, sequence: true, scalarItem: true, kind: "opaque", line: at + 1 });
      continue;
    }
    if (!m || ++count > LIMITS.maxNodes) stop(m ? "budget" : "yaml-subset");
    const token = { indent: m[1].length, sequence: Boolean(m[2]), key: m[3] || m[4] || m[5], line: at + 1, kind: "map" }, raw = m[6];
    if (raw && !/^#/.test(raw)) {
      const literal = contextOnly ? /^\|([+-])?(?:[ \t]+#.*)?$/.exec(raw) : /^\|(?:\s+#.*)?$/.exec(raw);
      if (literal) {
        const body = [], lineBreaks = [], ownerIndent = token.indent + (token.sequence ? 2 : 0);
        while (at + 1 < lines.length && (!lines[at + 1].trim() || /^ */.exec(lines[at + 1])[0].length > ownerIndent)) {
          body.push(lines[++at]); lineBreaks.push(at < lines.length - 1);
        }
        let contentIndent = null, leadingEmptyIndent = 0;
        for (const bodyLine of body) {
          const spaces = /^ */.exec(bodyLine)[0].length;
          if (bodyLine.slice(spaces) === "") { if (contentIndent === null) leadingEmptyIndent = Math.max(leadingEmptyIndent, spaces); continue; }
          if (contentIndent === null) { if (spaces <= ownerIndent || leadingEmptyIndent > spaces) stop("yaml-subset"); contentIndent = spaces; }
          else if (spaces < contentIndent) stop("yaml-subset");
        }
        token.kind = "block";
        if (contextOnly) {
          token.sourceBytes = Buffer.byteLength(body.join("\n"));
          // Cook only the supported literal subset: remove inferred YAML
          // indentation, normalize source line breaks and apply chomping.
          // In particular, github-script must see this exact JavaScript text.
          const cooked = body.map((line, index) => (contentIndent === null ? "" : line.slice(contentIndent)) + (lineBreaks[index] ? "\n" : "")).join("");
          const stripped = cooked.replace(/\n+$/, "");
          token.value = literal[1] === "+" ? cooked : literal[1] === "-" ? stripped : stripped + (contentIndent !== null && cooked.endsWith("\n") ? "\n" : "");
        } else token.value = body.join("\n");
      } else if (contextOnly && raw.trimStart().startsWith("[")) {
        count += opaqueSequenceAtoms(raw.trimStart());
        if (count > LIMITS.maxNodes) stop("budget");
        token.kind = "opaque";
      } else { token.kind = "scalar"; token.value = scalar(raw, token.key); }
    }
    tokens.push(token);
  }
  let at = 0;
  function pair(token, indent, depth) {
    if (depth > LIMITS.maxDepth) stop("budget");
    const node = { ...token, children: new Map() }; at++;
    if (node.kind === "map" && tokens[at]?.indent > indent) node.children = tokens[at].sequence ? sequence(tokens[at].indent, depth + 1) : mapping(tokens[at].indent, depth + 1);
    else if (tokens[at]?.indent > indent) stop("yaml-subset");
    return node;
  }
  function mapping(indent, depth) {
    const entries = new Map();
    while (at < tokens.length && tokens[at].indent === indent && !tokens[at].sequence) {
      const token = tokens[at]; if (entries.has(token.key)) stop("yaml-subset");
      entries.set(token.key, pair(token, indent, depth));
    }
    if (tokens[at]?.indent > indent) stop("yaml-subset"); return entries;
  }
  function sequence(indent, depth) {
    const items = [];
    while (at < tokens.length && tokens[at].indent === indent && tokens[at].sequence) {
      if (tokens[at].scalarItem) {
        if (depth > LIMITS.maxDepth) stop("budget");
        const token = tokens[at++];
        if (tokens[at]?.indent > indent) stop("yaml-subset");
        items.push({ line: token.line, kind: "opaque", fields: new Map() });
        continue;
      }
      const token = tokens[at], fields = new Map(), first = pair(token, indent + 2, depth);
      fields.set(token.key, first);
      if (tokens[at]?.indent === indent + 2 && !tokens[at].sequence) for (const [key, value] of mapping(indent + 2, depth + 1)) { if (fields.has(key)) stop("yaml-subset"); fields.set(key, value); }
      if (tokens[at]?.indent > indent) stop("yaml-subset"); items.push({ line: token.line, fields });
    }
    return items;
  }
  if (!tokens.length || tokens[0].indent !== 0 || tokens[0].sequence) stop("yaml-subset");
  const root = mapping(0, 0); if (at !== tokens.length) stop("yaml-subset"); return root;
}
function plainMap(node) { return node?.kind === "map" && node.children instanceof Map; }
function plain(node) { return node?.kind === "scalar" ? node.value : null; }
function permissions(node) {
  if (!node) return { configuredPermissions: "unknown", oidcRequested: false, permissionLine: null };
  const value = plain(node); let access = "none-requested", oidc = false;
  if (value === "write-all") { access = "write-requested"; oidc = true; }
  else if (value === "read-all") access = "read-requested";
  else if (value !== "{}") {
    if (!plainMap(node) || node.children.size === 0) return null;
    for (const [key, item] of node.children) {
      const level = plain(item), allowed = ["id-token", "copilot-requests"].includes(key) ? ["write", "none"] : key === "vulnerability-alerts" ? ["read", "none"] : ["read", "write", "none"];
      if (!PERMISSIONS.has(key) || !allowed.includes(level)) return null;
      if (key === "id-token") oidc = level === "write";
      else if (level === "write") access = "write-requested";
      else if (level === "read" && access === "none-requested") access = "read-requested";
    }
  }
  return { configuredPermissions: access, oidcRequested: oidc, permissionLine: node.line };
}
function pathname(value, root = false) {
  if (root && value === ".") return "";
  if (typeof value !== "string" || !value || value.length > 1024 || !/^[A-Za-z0-9._@/-]+$/.test(value)) return null;
  const parts = value.split("/");
  if (parts.length > 32 || parts.some(part => !part || part === "." || part === ".." || part.endsWith(".") || part.toLowerCase() === ".git" || /^(?:con|prn|aux|nul|com[0-9]|lpt[0-9])(?:\.|$)/i.test(part))) return null;
  return value;
}
function checkout(step) {
  const withNode = step.get("with"); if (withNode && !plainMap(withNode)) return null;
  const fields = withNode?.children || new Map();
  if ([...fields.values()].some(node => node.kind !== "scalar")) return null;
  if ([...fields.keys()].some(key => !["ref", "repository", "path", "persist-credentials", "fetch-depth"].includes(key))) return null;
  const repository = plain(fields.get("repository"));
  if (fields.has("repository") && !["${{ github.repository }}", "${{ github.event.pull_request.head.repo.full_name }}"].includes(repository)) return null;
  if (fields.has("persist-credentials") && !["true", "false"].includes(plain(fields.get("persist-credentials")))) return null;
  if (fields.has("fetch-depth") && !/^\d{1,6}$/.test(plain(fields.get("fetch-depth")) || "")) return null;
  const selectedPath = fields.has("path") ? pathname(plain(fields.get("path")), true) : "";
  if (selectedPath === null) return null;
  const ref = plain(fields.get("ref"));
  const head = /^\$\{\{[ \t]*(github\.event\.pull_request\.head\.(?:sha|ref)|github\.head_ref)[ \t]*\}\}$/.exec(ref || "");
  if (head && head[1] !== "github.event.pull_request.head.sha" && repository !== "${{ github.event.pull_request.head.repo.full_name }}") return null;
  return { path: selectedPath, head: Boolean(head) };
}
function command(node) {
  if (!["scalar", "block"].includes(node?.kind) || node.value.length > 8192 || node.value.includes("${{")) return null;
  const lines = node.value.split(/\r?\n/).map(line => line.trim()).filter(line => line && !line.startsWith("#"));
  if (lines.length !== 1) return null;
  // Exact words only, no options, substitution, compound command or suffix.
  const match = /^(?:(bash|sh|python3|node) +)?(?:"([A-Za-z0-9._@/-]+)"|'([A-Za-z0-9._@/-]+)'|([A-Za-z0-9._@/-]+))(?: +#.*)?$/.exec(lines[0]);
  if (!match) return null;
  const interpreter = match[1] || "direct", raw = match[2] || match[3] || match[4];
  if (raw.startsWith("-") || (interpreter === "direct" && !raw.startsWith("./"))) return null;
  const target = pathname(raw.startsWith("./") ? raw.slice(2) : raw);
  if (target === null || (interpreter === "node" ? !/\.[cm]?js$/.test(target) : interpreter === "python3" ? !/\.py$/.test(target) : !/\.(?:sh|bash)$/.test(target))) return null;
  return { path: target, interpreter };
}
function validWorkflowDescription(node) { return ["scalar", "block"].includes(node?.kind) && typeof node.value === "string"; }
function validWorkflowIdentifier(value) { return typeof value === "string" && /^[A-Za-z_][A-Za-z0-9_-]*$/.test(value); }
function validWorkflowStepIds(items) {
  if (!Array.isArray(items)) return false;
  const ids = new Set();
  for (const item of items) if (item.fields.has("id")) {
    const id = plain(item.fields.get("id")); if (!validWorkflowIdentifier(id) || ids.has(id)) return false; ids.add(id);
  }
  return true;
}
function inspectWorkflowFlow(file, text) {
  const gaps = new Set(), matches = []; let jobs = 0, steps = 0;
  const result = status => ({ status, matches, jobs, steps, gaps: [...gaps] });
  if (typeof file !== "string" || !/^\.github\/workflows\/[^/]+\.ya?ml$/i.test(file) || typeof text !== "string") return result("excluded");
  if (text.length > LIMITS.maxFileBytes || Buffer.byteLength(text) > LIMITS.maxFileBytes) { gaps.add("budget"); return result("budget"); }
  try {
    const root = parse(text), on = root.get("on");
    const targetEvent = plain(on) === "pull_request_target" || (plainMap(on) && on.children.size === 1 && on.children.has("pull_request_target") && plainMap(on.children.get("pull_request_target")) && on.children.get("pull_request_target").children.size === 0);
    if (!targetEvent) { gaps.add("unsupported-event"); return result("analyzed"); }
    const jobNodes = root.get("jobs"); if (!plainMap(jobNodes)) stop("yaml-subset");
    if (jobNodes.children.size > LIMITS.maxJobs) stop("budget");
    if ([...jobNodes.children.keys()].some(name => !validWorkflowIdentifier(name))) stop("job-context");
    if (root.has("permissions") && !permissions(root.get("permissions"))) stop("permission-context");
    for (const job of jobNodes.children.values()) {
      jobs++;
      if (!plainMap(job)) { gaps.add("job-context"); continue; }
      const fields = job.children;
      if (["name", "run-name"].some(key => root.has(key) && !["scalar", "block"].includes(root.get(key).kind)) || (fields.has("name") && !["scalar", "block"].includes(fields.get("name").kind)) || [...root.keys()].some(key => !["name", "on", "permissions", "jobs", "run-name"].includes(key)) || [...fields.keys()].some(key => !["name", "runs-on", "permissions", "steps"].includes(key)) || !/^(?:ubuntu-(?:latest|22\.04|24\.04)|macos-latest)$/.test(plain(fields.get("runs-on")) || "")) { gaps.add("job-context"); continue; }
      const permission = permissions(fields.has("permissions") ? fields.get("permissions") : root.get("permissions"));
      if (!permission) { gaps.add("permission-context"); continue; }
      const sequence = fields.get("steps"); if (sequence?.kind !== "map" || !Array.isArray(sequence.children)) { gaps.add("job-context"); continue; }
      if (steps + sequence.children.length > LIMITS.maxSteps) stop("budget");
      if (!validWorkflowStepIds(sequence.children)) { gaps.add("job-context"); continue; }
      let source = null;
      for (const item of sequence.children) {
        steps++; const step = item.fields;
        if ((step.has("name") && !["scalar", "block"].includes(step.get("name").kind)) || [...step.keys()].some(key => !["name", "id", "uses", "run", "with", "shell"].includes(key)) || step.has("uses") === step.has("run")) { source = null; gaps.add("step-context"); continue; }
        const uses = plain(step.get("uses"));
        if (uses !== null) {
          if (step.has("shell") || !/^actions\/checkout@[a-f0-9]{40}$/.test(uses)) { source = null; gaps.add("unknown-step"); continue; }
          const next = checkout(step); source = next?.head ? { ...next, line: item.line } : null;
          if (!next) gaps.add("checkout-context"); continue;
        }
        if (step.has("with") || (step.has("shell") && !["bash", "sh"].includes(plain(step.get("shell"))))) { source = null; gaps.add("step-context"); continue; }
        const executable = command(step.get("run"));
        if (!executable) { source = null; gaps.add("command-context"); continue; }
        if (source) {
          if (source.path && !executable.path.startsWith(source.path + "/")) gaps.add("different-workspace-path");
          else matches.push({ file, line: step.get("run").line, eventLine: on.line, jobLine: job.line, checkoutLine: source.line,
            ...permission, permissionScope: fields.has("permissions") ? "job" : root.has("permissions") ? "workflow" : "unspecified",
            interpreter: executable.interpreter, checkoutPathSha256: hash(source.path), scriptPathSha256: hash(executable.path) });
        }
        // Executed program semantics are unknown; do not carry this provenance
        // through a run step into a later source request or command.
        source = null;
      }
    }
    return result(matches.length ? "matched" : "analyzed");
  } catch (error) {
    if (!error.flowCode) throw error;
    gaps.add(error.flowCode); matches.length = 0; return result(error.flowCode === "budget" ? "budget" : "abstained");
  }
}
function inspectWorkflowFlows(sourceFiles, { workflowFiles, sourceContext } = {}) {
  const matches = [], statusCounts = { matched: 0, analyzed: 0, abstained: 0, excluded: 0, budget: 0 }, gapCounts = Object.fromEntries(GAPS.map(key => [key, 0]));
  let files = 0, bytes = 0, jobs = 0, steps = 0;
  const authoritative = Array.isArray(workflowFiles) ? new Set(workflowFiles) : null;
  for (const [file, text] of Object.entries(sourceFiles)) {
    if (sourceContext === "action-repository" || (authoritative && !authoritative.has(file)) || !/^\.github\/workflows\/[^/]+\.ya?ml$/i.test(file)) { statusCounts.excluded++; continue; }
    const size = typeof text === "string" ? Buffer.byteLength(text) : 0;
    if (typeof text !== "string" || text.length > LIMITS.maxFileBytes || size > LIMITS.maxFileBytes || files >= LIMITS.maxFiles || bytes + size > LIMITS.maxTotalBytes) { statusCounts.budget++; gapCounts.budget++; continue; }
    files++; bytes += size; const result = inspectWorkflowFlow(file, text); jobs += result.jobs; steps += result.steps;
    if (matches.length + result.matches.length > LIMITS.maxFacts) { statusCounts.budget++; gapCounts.budget++; continue; }
    statusCounts[result.status]++; for (const gap of result.gaps) gapCounts[gap]++; matches.push(...result.matches);
  }
  return { matches, coverage: { complete: false, scope: "workflow-checkout-execution-request-graph", filesRead: files, bytesRead: bytes, jobsExamined: jobs, stepsExamined: steps, matchedChains: matches.length, statusCounts, gapCounts,
    limits: LIMITS, actualGrantsResolved: false, requestedSourceBytesVerified: false, conditionsResolved: false, executionObserved: false } };
}
function publicWorkflowFlowCoverage(value) {
  if (!value || typeof value !== "object" || Array.isArray(value)) return undefined;
  const count = (n, cap) => Number.isSafeInteger(n) && n >= 0 && n <= cap ? n : null;
  return { complete: false, scope: "workflow-checkout-execution-request-graph", filesRead: count(value.filesRead, LIMITS.maxFiles), bytesRead: count(value.bytesRead, LIMITS.maxTotalBytes), jobsExamined: count(value.jobsExamined, LIMITS.maxFiles * LIMITS.maxJobs), stepsExamined: count(value.stepsExamined, LIMITS.maxFiles * LIMITS.maxSteps), matchedChains: count(value.matchedChains, LIMITS.maxFacts),
    statusCounts: Object.fromEntries(["matched", "analyzed", "abstained", "excluded", "budget"].map(key => [key, count(value.statusCounts?.[key], key === "excluded" || key === "budget" ? Number.MAX_SAFE_INTEGER : LIMITS.maxFiles)])), gapCounts: Object.fromEntries(GAPS.map(key => [key, count(value.gapCounts?.[key], Number.MAX_SAFE_INTEGER)])), limits: { ...LIMITS }, actualGrantsResolved: false, requestedSourceBytesVerified: false, conditionsResolved: false, executionObserved: false };
}
module.exports = { inspectWorkflowFlow, inspectWorkflowFlows, publicWorkflowFlowCoverage, readActionsMappingSubset: text => parse(text), readActionsContextMappingSubset: text => {
  if (typeof text !== "string" || Buffer.byteLength(text) > LIMITS.maxFileBytes) stop("budget");
  return parse(text, true);
}, readConfiguredPermissionRequest: permissions, validWorkflowIdentifier, validWorkflowStepIds, validWorkflowDescription, LIMITS };
