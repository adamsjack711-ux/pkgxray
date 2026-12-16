"use strict";

// Data-only bounded reader. No shell, Actions expression or network execution.
const crypto = require("node:crypto");
const { readActionsMappingSubset, validWorkflowIdentifier, validWorkflowStepIds, LIMITS: MAPPING_LIMITS } = require("./actions-workflow-flows");
const LIMITS = Object.freeze({ maxNodes: MAPPING_LIMITS.maxNodes, maxDepth: MAPPING_LIMITS.maxDepth, maxFiles: 100, maxFileBytes: 262144, maxTotalBytes: 4194304, maxJobs: 64, maxSteps: 256, maxRunBytes: 16384, maxWords: 4096, maxOperations: 200000, maxFacts: 256, timeoutMs: 1000 });
const GAPS = ["yaml-subset", "workflow-context", "job-context", "step-context", "env-context", "shell-context", "shell-subset", "request-subset", "budget", "internal-error"];
const CONTROL_BINDINGS = new Set("PATH IFS BASH_ENV ENV SHELLOPTS BASHOPTS CDPATH GLOBIGNORE POSIXLY_CORRECT HOME XDG_CONFIG_HOME CURL_HOME CURL_CA_BUNDLE SSL_CERT_FILE SSL_CERT_DIR LD_PRELOAD LD_LIBRARY_PATH DYLD_INSERT_LIBRARIES DYLD_LIBRARY_PATH".split(" "));
const SPECIAL_BINDINGS = new Set("_ RANDOM SRANDOM SECONDS EPOCHREALTIME EPOCHSECONDS LINENO BASHPID UID EUID PPID PWD OLDPWD SHLVL OPTIND OPTARG OPTERR REPLY DIRSTACK PIPESTATUS FUNCNAME GROUPS HISTCMD HISTFILE HISTFILESIZE HISTSIZE HISTCONTROL HISTIGNORE HISTTIMEFORMAT histchars COPROC MAPFILE PROMPT_COMMAND PS0 PS1 PS2 PS3 PS4 TMOUT TIMEFORMAT FIGNORE EXECIGNORE HOSTNAME HOSTTYPE OSTYPE MACHTYPE SHELL TERM COLUMNS LINES".split(" "));
const reservedBinding = key => CONTROL_BINDINGS.has(key) || SPECIAL_BINDINGS.has(key) || /^(?:BASH(?:_|$)|COMP_|READLINE_)/.test(key);
const digest = value => crypto.createHash("sha256").update(value).digest("hex");
const scalar = node => node?.kind === "scalar" ? node.value : undefined;
const map = node => node?.kind === "map" && node.children instanceof Map ? node.children : null;
function stop(code) { const error = new Error(code); error.flowCode = code; throw error; }
function tick(state, count = 1) { state.operations += count; if (state.operations > LIMITS.maxOperations || Date.now() > state.deadline) stop("budget"); }
function secret(text, at) { return /^\$\{\{[ \t]*secrets\.([A-Za-z_][A-Za-z0-9_]*)[ \t]*\}\}/.exec(text.slice(at)); }
function append(token, literal, sources = []) {
  if (token.literal.length + literal.length > LIMITS.maxRunBytes || token.sources.length + sources.length > LIMITS.maxFacts) stop("budget");
  token.literal += literal; token.sources.push(...sources);
}
function environment(node, inherited, state) {
  const result = new Map(inherited); if (!node) return result;
  const fields = map(node); if (!fields) stop("env-context");
  for (const [key, value] of fields) {
    tick(state); const text = scalar(value); if (/^(?:GITHUB_|RUNNER_)/.test(key) || reservedBinding(key) || !/^[A-Za-z_][A-Za-z0-9_]*$/.test(key) || text === undefined) stop("env-context");
    const sources = []; let literal = "";
    for (let at = 0; at < text.length;) {
      tick(state); const match = secret(text, at);
      if (match) { if (sources.length >= LIMITS.maxFacts) stop("budget"); sources.push({ sourceSha256: digest(match[1]), sourceLine: value.line }); at += match[0].length; }
      else { if (text.startsWith("${{", at)) stop("env-context"); literal += text[at++]; }
    }
    if (literal.length > LIMITS.maxRunBytes) stop("budget");
    result.set(key, { literal, sources });
  }
  return result;
}
// Quote-aware words with expansion provenance. Single-quoted shell parameters
// and escaped dollars stay literal. Actions expressions precede shell quoting.
function words(line, bindings, sourceLine, state) {
  const result = []; let token = null, quote = null;
  const ensure = () => token ||= { literal: "", sources: [], dynamic: false, unquoted: false };
  for (let at = 0; at < line.length;) {
    tick(state); const ch = line[at], expression = secret(line, at);
    if (expression) { append(ensure(), "", [{ sourceSha256: digest(expression[1]), sourceLine }]); token.dynamic = true; if (!quote) token.unquoted = true; at += expression[0].length; continue; }
    if (line.startsWith("${{", at)) stop("shell-subset");
    if (ch === "\\" && quote !== "'") {
      if (at + 1 === line.length) stop("shell-subset");
      const next = line[at + 1];
      if (quote === '"' && !['$', '`', '"', "\\"].includes(next)) append(ensure(), "\\");
      append(ensure(), next); at += 2; continue;
    }
    if (ch === quote) { quote = null; at++; continue; }
    if (!quote && (ch === "'" || ch === '"')) { ensure(); quote = ch; at++; continue; }
    if (!quote && /[ \t]/.test(ch)) { if (token) { result.push(token); token = null; } at++; continue; }
    if (!quote && ch === "#" && !token) break;
    if (quote !== "'" && ch === "$") {
      const match = /^(?:\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*))/.exec(line.slice(at));
      if (!match) stop("shell-subset");
      const value = bindings.get(match[1] || match[2]); if (!value) stop("shell-subset");
      append(ensure(), value.literal, value.sources); tick(state, value.sources.length); token.dynamic = true; if (!quote) token.unquoted = true; at += match[0].length; continue;
    }
    if (quote !== "'" && ch === "`") stop("shell-subset");
    if (!quote && /[;&|<>()*?\[\]{}~]/.test(ch)) stop("shell-subset");
    append(ensure(), ch); at++;
  }
  if (quote) stop("shell-subset"); if (token) result.push(token);
  state.words += result.length; if (state.words > LIMITS.maxWords) stop("budget"); return result;
}
function request(tokens, state) {
  if (tokens[0]?.literal !== "curl" || tokens[0].dynamic) stop("shell-subset");
  let destination = false; const sources = [];
  for (let at = 1; at < tokens.length; at++) {
    tick(state); const token = tokens[at], option = token.literal;
    if (token.unquoted && token.dynamic) stop("request-subset");
    if (!token.dynamic && ["-s", "-S", "-sS", "--silent", "--show-error", "--fail", "--fail-with-body"].includes(option)) continue;
    const body = !token.dynamic && ["-d", "--data", "--data-raw", "--data-binary", "--data-urlencode"].includes(option);
    const header = !token.dynamic && ["-H", "--header"].includes(option);
    if (body || header) {
      const operand = tokens[++at]; if (!operand || (operand.dynamic && operand.unquoted) || operand.literal.startsWith("@")) stop("request-subset");
      // urlencode supports additional file syntax; exclude all '='/'@' forms.
      if (option === "--data-urlencode" && /[@=]/.test(operand.literal)) stop("request-subset");
      if (header && !operand.literal.includes(":")) stop("request-subset");
      if (sources.length + operand.sources.length > LIMITS.maxFacts) stop("budget");
      tick(state, operand.sources.length);
      for (const source of operand.sources) sources.push({ ...source, operand: header ? "header" : "body" }); continue;
    }
    if (!token.dynamic && ["--url", "-X", "--request"].includes(option)) {
      const operand = tokens[++at]; if (!operand || operand.dynamic) stop("request-subset");
      if (option === "--url") { if (destination || !/^https?:\/\/[^\s]+$/.test(operand.literal)) stop("request-subset"); destination = true; }
      else if (!/^(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)$/.test(operand.literal)) stop("request-subset");
      continue;
    }
    if (!destination && !token.dynamic && /^https?:\/\/[^\s]+$/.test(option)) { destination = true; continue; }
    stop("request-subset");
  }
  if (!destination) stop("request-subset"); return sources;
}
function run(node, inherited, state) {
  if (!["scalar", "block"].includes(node?.kind)) stop("shell-subset");
  if (Buffer.byteLength(node.value) > LIMITS.maxRunBytes) stop("budget");
  const bindings = new Map(inherited), matches = [];
  const lines = node.value.split(/\r?\n/);
  for (let index = 0; index < lines.length; index++) {
    const text = lines[index].trim(), line = node.line + (node.kind === "block" ? index + 1 : 0);
    if (!text || text.startsWith("#")) continue;
    const assignment = /^(?:export[ \t]+)?([A-Za-z_][A-Za-z0-9_]*)=/.exec(text);
    if (assignment) {
      if (reservedBinding(assignment[1])) stop("shell-context");
      const values = words(text.slice(assignment[0].length), bindings, line, state);
      if (values.length > 1) stop("shell-subset");
      bindings.set(assignment[1], values[0] || { literal: "", sources: [] }); continue;
    }
    const tokens = words(text, bindings, line, state);
    if (!tokens.length) continue;
    if (tokens[0].literal === "unset" && !tokens[0].dynamic) {
      if (tokens.length !== 2 || tokens[1].dynamic || !/^[A-Za-z_][A-Za-z0-9_]*$/.test(tokens[1].literal)) stop("shell-subset");
      if (reservedBinding(tokens[1].literal)) stop("shell-context");
      bindings.set(tokens[1].literal, { literal: "", sources: [] }); continue;
    }
    const sources = request(tokens, state);
    if (matches.length + sources.length > LIMITS.maxFacts) stop("budget");
    tick(state, sources.length);
    for (const source of sources) matches.push({ line, ...source });
  }
  return matches;
}
function inspectWorkflowSecretFlow(file, text, state = { operations: 0, words: 0, deadline: Date.now() + LIMITS.timeoutMs }) {
  let jobs = 0, steps = 0; const gaps = new Set(), matches = [];
  const result = status => ({ status, jobs, steps, matches, gaps: [...gaps] });
  if (!/^\.github\/workflows\/[^/]+\.ya?ml$/i.test(file) || typeof text !== "string") return result("excluded");
  try {
    if (Buffer.byteLength(text) > LIMITS.maxFileBytes) stop("budget");
    const root = readActionsMappingSubset(text), jobMap = map(root.get("jobs"));
    // Event/if expressions are unresolved conditions, never availability proof.
    if (!root.has("on") || !jobMap || [...root.keys()].some(key => !["name", "run-name", "on", "env", "permissions", "jobs", "concurrency"].includes(key))) stop("workflow-context");
    if (jobMap.size > LIMITS.maxJobs) stop("budget");
    const workflowEnv = environment(root.get("env"), [], state);
    for (const [id, job] of jobMap) {
      tick(state); jobs++; const fields = map(job);
      if (!validWorkflowIdentifier(id) || !fields || [...fields.keys()].some(key => !["name", "runs-on", "env", "permissions", "steps", "if", "needs", "timeout-minutes", "continue-on-error"].includes(key)) || !/^(?:ubuntu-(?:latest|22\.04|24\.04)|macos-latest)$/.test(scalar(fields.get("runs-on")) || "")) { gaps.add("job-context"); continue; }
      const sequence = fields.get("steps")?.children;
      if (!Array.isArray(sequence) || !validWorkflowStepIds(sequence)) { gaps.add("job-context"); continue; }
      if (steps + sequence.length > LIMITS.maxSteps) stop("budget");
      let jobEnv; try { jobEnv = environment(fields.get("env"), workflowEnv, state); } catch (error) { if (error.flowCode === "budget") throw error; gaps.add(error.flowCode || "internal-error"); continue; }
      for (const item of sequence) {
        tick(state); steps++; const step = item.fields;
        if (!step.has("run")) { gaps.add("step-context"); continue; }
        try {
          if ([...step.keys()].some(key => !["id", "name", "run", "env", "shell", "if", "timeout-minutes", "continue-on-error", "working-directory"].includes(key))) stop("step-context");
          if (step.has("shell") && !["bash", "sh"].includes(scalar(step.get("shell")))) stop("shell-context");
          const env = environment(step.get("env"), jobEnv, state);
          const found = run(step.get("run"), env, state);
          if (matches.length + found.length > LIMITS.maxFacts) stop("budget");
          matches.push(...found.map(match => ({ file, jobLine: job.line, stepLine: item.line, ...match })));
        } catch (error) { if (error.flowCode === "budget") throw error; gaps.add(error.flowCode || "internal-error"); }
      }
    }
    return result(matches.length ? "matched" : gaps.size ? "abstained" : "analyzed");
  } catch (error) { gaps.add(error.flowCode || "internal-error"); matches.length = 0; return result(error.flowCode === "budget" ? "budget" : "abstained"); }
}
function inspectWorkflowSecretFlows(sourceFiles, { workflowFiles, sourceContext } = {}) {
  const matches = [], state = { operations: 0, words: 0, deadline: Date.now() + LIMITS.timeoutMs };
  const statusCounts = Object.fromEntries(["matched", "analyzed", "abstained", "excluded", "budget"].map(key => [key, 0])), gapCounts = Object.fromEntries(GAPS.map(key => [key, 0]));
  let filesRead = 0, bytesRead = 0, jobsExamined = 0, stepsExamined = 0;
  const roles = Array.isArray(workflowFiles) ? new Set(workflowFiles) : null;
  for (const [file, text] of Object.entries(sourceFiles)) {
    if (sourceContext === "action-repository" || (roles && !roles.has(file)) || !/^\.github\/workflows\/[^/]+\.ya?ml$/i.test(file)) { statusCounts.excluded++; continue; }
    const bytes = typeof text === "string" ? Buffer.byteLength(text) : 0;
    if (typeof text !== "string" || bytes > LIMITS.maxFileBytes || filesRead >= LIMITS.maxFiles || bytesRead + bytes > LIMITS.maxTotalBytes) { statusCounts.budget++; gapCounts.budget++; continue; }
    filesRead++; bytesRead += bytes; const result = inspectWorkflowSecretFlow(file, text, state); jobsExamined += result.jobs; stepsExamined += result.steps;
    if (matches.length + result.matches.length > LIMITS.maxFacts) { statusCounts.budget++; gapCounts.budget++; continue; }
    statusCounts[result.status]++; for (const gap of result.gaps) gapCounts[gap]++; matches.push(...result.matches);
  }
  return { matches, coverage: { complete: false, scope: "workflow-secret-context-request-operands", filesRead, bytesRead, jobsExamined, stepsExamined, matchedChains: matches.length, operations: state.operations, statusCounts, gapCounts, limits: LIMITS, secretAvailabilityResolved: false, runtimeBindingsVerified: false, conditionsResolved: false, executionObserved: false, fileStagingSupported: false } };
}
function publicWorkflowSecretFlowCoverage(value) {
  if (!value || typeof value !== "object" || Array.isArray(value)) return undefined;
  const count = number => Number.isSafeInteger(number) && number >= 0 && number <= Number.MAX_SAFE_INTEGER ? number : null;
  return { complete: false, scope: "workflow-secret-context-request-operands", ...Object.fromEntries(["filesRead", "bytesRead", "jobsExamined", "stepsExamined", "matchedChains", "operations"].map(key => [key, count(value[key])])), statusCounts: Object.fromEntries(["matched", "analyzed", "abstained", "excluded", "budget"].map(key => [key, count(value.statusCounts?.[key])])), gapCounts: Object.fromEntries(GAPS.map(key => [key, count(value.gapCounts?.[key])])), limits: { ...LIMITS }, secretAvailabilityResolved: false, runtimeBindingsVerified: false, conditionsResolved: false, executionObserved: false, fileStagingSupported: false };
}
module.exports = { inspectWorkflowSecretFlow, inspectWorkflowSecretFlows, publicWorkflowSecretFlowCoverage, LIMITS };
