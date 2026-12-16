"use strict";

// T1 — minimal MCP *client*: connect to an MCP server over stdio or streamable
// HTTP, perform the read-only lifecycle handshake (initialize →
// notifications/initialized), call tools/list (paginated), and return a
// normalized manifest.
//
// Read-only, hard invariant: this module can enumerate and NOTHING else.
// It never calls tools/call, never reads a resource, never invokes a prompt —
// there is deliberately no generic "call any method" surface exported.
//
// The one place pkgxray's "never executes what it inspects" promise narrows:
// enumerating a *stdio* server means SPAWNING it — there is no manifest
// without a connection. The spawn is therefore treated like any untrusted
// process (mirroring bin/mcp-server.js's buffer-cap discipline, inverted):
//   - scrubbed child env (allowlist only — no inherited secrets),
//   - hard wall-clock timeout on the whole enumeration,
//   - the child's process group is killed on settle (SIGTERM, then SIGKILL),
//   - bounded stdout/stderr buffers so a chatty or hostile server can't OOM us.
// The recommended order is package-scan-first (guardExtension) — enforced by
// the caller (src/mcp-audit.js / bin/audit.js), not here.

const { spawn } = require("node:child_process");
const fs = require("node:fs");
const http = require("node:http");
const https = require("node:https");
const net = require("node:net");
const path = require("node:path");
const { prepareMcpSandbox } = require("./mcp-sandbox");

// Newest protocol revision this client knows; servers negotiate down in the
// initialize response and we accept whatever they answer with — enumeration
// only needs tools/list, which every revision has.
const PROTOCOL_VERSION = "2025-06-18";
const CLIENT_INFO = {
  name: "pkgxray-mcp-adapter",
  version: require("../package.json").version
};

// Mirror bin/mcp-server.js's MAX_BUFFER_BYTES: 4 MiB is comfortably larger
// than any realistic JSON-RPC frame or tool manifest.
const MAX_OUTPUT_BYTES = 4 * 1024 * 1024;
const DEFAULT_TIMEOUT_MS = 15_000;
// After the server exits, wait this long for its pipes to close (so stderr is
// drained into the error) before failing pending requests anyway. A grandchild
// that inherited stdio can hold the pipes open indefinitely, so `close` alone
// would turn an early exit into a full-timeout hang.
const EXIT_DRAIN_GRACE_MS = 250;
// A manifest with more pages than this is not a manifest, it's a tarpit.
const MAX_LIST_PAGES = 50;

// Environment allowlist for the spawned server: enough to run a normal
// Node/Python launcher, nothing that carries credentials. Everything else
// (AWS_*, GITHUB_TOKEN, npm_config_*, SSH_AUTH_SOCK, ...) is withheld.
//
// SECURITY: PATH is deliberately NOT inherited from the operator. The child's
// `command` is untrusted (the package we're inspecting picks it). If the
// operator's PATH contained a package-writable dir (e.g. `node_modules/.bin/`
// shims, or `.` early on the path), spawning against it would hand binary
// selection to the very package we're auditing. We pin a minimal, fixed system
// PATH in the child env instead (see MINIMAL_PATH), and resolve bare command
// names in the PARENT via resolveCommand(): fixed system dirs first, then the
// operator's PATH with relative + node_modules entries stripped (warned when
// used). The child's own subprocess resolution stays pinned to MINIMAL_PATH.
const ENV_ALLOWLIST = [
  "HOME",
  "TMPDIR",
  "TMP",
  "TEMP",
  "LANG",
  "LC_ALL",
  "SHELL",
  // Windows process bootstrap essentials.
  "SYSTEMROOT",
  "COMSPEC",
  "PATHEXT"
];

// A fixed, minimal system PATH — never the operator's. None of these dirs is
// package-writable on a sane host, so the untrusted `command` can only resolve
// to a real system binary (node/python launchers live here or are passed by
// absolute path).
const MINIMAL_PATH =
  process.platform === "win32"
    ? "C:\\Windows\\System32;C:\\Windows"
    : "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin";

// Keys a caller must NOT be able to reintroduce via extraEnv — they change which
// binary runs or inject code into it, defeating the whole scrub. PATH is here so
// extraEnv can't put the operator's PATH back; LD_PRELOAD/DYLD_*/NODE_OPTIONS are
// classic code-injection vectors. Case-insensitive on the key.
const ENV_DENYLIST = new Set(
  [
    "PATH",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "DYLD_FRAMEWORK_PATH",
    "NODE_OPTIONS",
    "PYTHONSTARTUP",
    "BASH_ENV",
    "ENV",
    "IFS"
  ].map((k) => k.toUpperCase())
);

function isAllowedEnvOverride(key) {
  return /^[A-Za-z_][A-Za-z0-9_]*$/.test(key) && !ENV_DENYLIST.has(key.toUpperCase());
}

function scrubbedEnv(extraEnv) {
  const env = {};
  for (const key of ENV_ALLOWLIST) {
    if (process.env[key] !== undefined) env[key] = process.env[key];
  }
  // Fixed system PATH — see MINIMAL_PATH. Never the operator's PATH.
  env.PATH = MINIMAL_PATH;
  // Explicit caller opt-in only (a server that genuinely needs a config var);
  // nothing is ever inherited implicitly. The denylist stops a caller from
  // reintroducing PATH/LD_PRELOAD/NODE_OPTIONS and undoing the scrub.
  if (extraEnv && typeof extraEnv === "object") {
    for (const [key, value] of Object.entries(extraEnv)) {
      if (typeof value !== "string") continue;
      if (!isAllowedEnvOverride(key)) continue;
      env[key] = value;
    }
  }
  return env;
}

function isExecutableFile(candidate) {
  try {
    const st = fs.statSync(candidate);
    if (!st.isFile()) return false;
    if (process.platform !== "win32") fs.accessSync(candidate, fs.constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

// Resolve a bare command name to an absolute path in the PARENT process, so
// binary selection never depends on the child's scrubbed environment. (spawn
// resolves bare names against the CHILD's env.PATH = MINIMAL_PATH, which made
// every launcher outside the fixed system dirs — /opt/homebrew/bin/node,
// ~/.local/bin shims — fail with ENOENT even when the operator's shell finds
// them.) Two tiers, strictest first:
//   1. MINIMAL_PATH — fixed system dirs a scanned package cannot write to.
//   2. The operator's PATH, minus the entries that break that guarantee:
//      relative dirs ("." / "") and anything under node_modules (package-
//      writable bin shims). A hit here is allowed — the operator typed the
//      command and their shell would resolve it identically — but it is
//      surfaced as a diagnostic warning naming the exact binary chosen.
// Explicit paths (anything containing a separator) pass through untouched, and
// an unresolved name passes through so spawn reports its usual ENOENT.
function resolveCommand(command, warnings) {
  if (command.includes("/") || command.includes("\\")) return command;
  const exts =
    process.platform === "win32"
      ? ["", ...(process.env.PATHEXT || ".COM;.EXE;.BAT;.CMD").split(";")]
      : [""];
  const findIn = (dirs) => {
    for (const dir of dirs) {
      for (const ext of exts) {
        const candidate = path.join(dir, command + ext);
        if (isExecutableFile(candidate)) return candidate;
      }
    }
    return null;
  };
  const minimalDirs = MINIMAL_PATH.split(path.delimiter);
  const system = findIn(minimalDirs);
  if (system) return system;
  const operatorDirs = (process.env.PATH || "")
    .split(path.delimiter)
    .filter((dir) => dir && path.isAbsolute(dir) && !/node_modules/i.test(dir));
  const operator = findIn(operatorDirs);
  if (operator) {
    if (Array.isArray(warnings)) {
      warnings.push(
        `command "${command}" resolved outside the minimal system PATH: ${operator}`
      );
    }
    return operator;
  }
  return command;
}

function initializeRequest(id) {
  return {
    jsonrpc: "2.0",
    id,
    method: "initialize",
    params: {
      protocolVersion: PROTOCOL_VERSION,
      capabilities: {},
      clientInfo: CLIENT_INFO
    }
  };
}

function toolsListRequest(id, cursor) {
  return {
    jsonrpc: "2.0",
    id,
    method: "tools/list",
    params: cursor ? { cursor } : {}
  };
}

const INITIALIZED_NOTIFICATION = {
  jsonrpc: "2.0",
  method: "notifications/initialized"
};

function rpcError(message, phase) {
  const error = new Error(message);
  error.phase = phase;
  return error;
}

// Normalize a raw tools/list tool entry. Every field is attacker-controlled;
// nothing here is trusted, this only pins the shape downstream code relies on.
function normalizeTool(tool) {
  if (!tool || typeof tool !== "object") return null;
  const name = typeof tool.name === "string" ? tool.name : "";
  if (!name) return null;
  return {
    name,
    title: typeof tool.title === "string" ? tool.title : null,
    description: typeof tool.description === "string" ? tool.description : "",
    inputSchema:
      tool.inputSchema && typeof tool.inputSchema === "object" ? tool.inputSchema : null,
    outputSchema:
      tool.outputSchema && typeof tool.outputSchema === "object" ? tool.outputSchema : null,
    annotations:
      tool.annotations && typeof tool.annotations === "object" ? tool.annotations : null,
    icons: Array.isArray(tool.icons) ? tool.icons : null,
    _meta: tool._meta && typeof tool._meta === "object" ? tool._meta : null
  };
}

// A partial or ambiguous list must never become an approved manifest. Retain
// the set across pages so duplicate names cannot hide one tool's description.
function validateToolsPage(result, names = new Set()) {
  if (!result || !Array.isArray(result.tools)) throw rpcError("invalid tools/list response: expected tools array", "rpc");
  if (result.nextCursor !== undefined && typeof result.nextCursor !== "string") {
    throw rpcError("invalid tools/list pagination cursor", "rpc");
  }
  for (const tool of result.tools) {
    if (!tool || typeof tool.name !== "string" || !tool.name || tool.name.length > 256 || names.has(tool.name)) {
      throw rpcError("invalid or duplicate tool name in manifest", "rpc");
    }
    names.add(tool.name);
    if (names.size > 10000) throw rpcError("manifest tool count exceeded limit", "transport");
  }
  return result.nextCursor || null;
}

function normalizeManifest({ transport, target, initializeResult, tools, diagnostics }) {
  const serverInfo =
    initializeResult && typeof initializeResult.serverInfo === "object"
      ? initializeResult.serverInfo
      : {};
  return {
    schemaVersion: 1,
    transport,
    target,
    protocolVersion:
      initializeResult && typeof initializeResult.protocolVersion === "string"
        ? initializeResult.protocolVersion
        : null,
    server: {
      name: typeof serverInfo.name === "string" ? serverInfo.name : "",
      version: typeof serverInfo.version === "string" ? serverInfo.version : "",
      title: typeof serverInfo.title === "string" ? serverInfo.title : null
    },
    capabilities:
      initializeResult && typeof initializeResult.capabilities === "object"
        ? initializeResult.capabilities
        : {},
    instructions:
      initializeResult && typeof initializeResult.instructions === "string"
        ? initializeResult.instructions
        : null,
    tools: (tools || []).map(normalizeTool).filter(Boolean),
    enumeratedAt: new Date().toISOString(),
    diagnostics: diagnostics || { warnings: [] }
  };
}

// ---------------------------------------------------------------------------
// stdio transport
// ---------------------------------------------------------------------------

async function enumerateStdio(command, args, options = {}) {
  if (typeof command !== "string" || command.length === 0) {
    throw new Error("stdio enumeration requires a command");
  }
  const timeoutMs = options.timeoutMs || DEFAULT_TIMEOUT_MS;
  const warnings = [];

  const launch = prepareMcpSandbox(resolveCommand(command, warnings), args || [], scrubbedEnv(options.extraEnv), options);
  const child = spawn(launch.command, launch.args, {
    cwd: launch.cwd,
    env: launch.env,
    stdio: ["pipe", "pipe", "pipe"],
    // Own process group so a server that spawns grandchildren can be killed
    // as a unit (POSIX). windowsHide keeps it from flashing a console.
    // NOTE: this only contains descendants that STAY in the group — a server
    // that calls setsid()/double-forks escapes it. See killChild's comment for
    // the honest limitation; a pure-Node parent cannot fully reap a setsid
    // grandchild without an OS sandbox.
    detached: process.platform !== "win32",
    windowsHide: true
  });

  let settled = false;
  let stdoutBytes = 0;
  let stderrBytes = 0;
  let stderrTail = "";
  let lineBuffer = "";
  const pending = new Map(); // id -> {resolve, reject}
  let nextId = 1;
  let escalateTimer = null;
  let stdinFailure = null;
  let transportClosed = false;
  let exited = child.exitCode !== null || child.signalCode !== null;
  child.once("exit", () => {
    exited = true;
    if (escalateTimer) {
      clearTimeout(escalateTimer);
      escalateTimer = null;
    }
  });

  // Signal the child's whole process group (POSIX). Because the child is a
  // group leader (detached:true below), kill(-pid) reaches every descendant
  // that stayed in the group.
  //
  // RESIDUAL LIMITATION (honest): a hostile server can call setsid()/double-fork
  // to move its grandchildren into a NEW session/process group. kill(-pid) can
  // never reach a group it does not know the id of, and a pure-Node parent has
  // no portable way to enumerate or contain a detached grandchild. So this
  // contains the common case (a server that forks helpers in-group) but CANNOT
  // guarantee a setsid escapee is reaped. Full containment needs an OS
  // sandbox/cgroup/job-object — out of scope for a zero-dep client.
  const signalGroup = (sig) => {
    try {
      if (process.platform !== "win32" && child.pid) process.kill(-child.pid, sig);
      else child.kill(sig);
    } catch {
      try {
        child.kill(sig);
      } catch {
        /* already gone */
      }
    }
  };

  // Best-effort synchronous teardown: SIGTERM the group, then arm a SIGKILL.
  // The escalation timer is NOT unref'd — see killChildAndWait for why the
  // timeout path must not let Node exit before the kill lands.
  const killChild = () => {
    if (exited) return;
    signalGroup("SIGTERM");
    if (!escalateTimer) {
      escalateTimer = setTimeout(() => {
        escalateTimer = null;
        signalGroup("SIGKILL");
      }, 500);
    }
  };

  // Kill and RESOLVE ONLY once the child is actually gone (or a hard deadline
  // passes). On the timeout path the previous code unref'd the SIGKILL timer,
  // so `node --test`/a short-lived process could exit after SIGTERM but before
  // SIGKILL fired — leaving the child alive. Awaiting the exit closes that gap.
  const killChildAndWait = () =>
    new Promise((resolve) => {
      if (exited) {
        resolve();
        return;
      }
      let done = false;
      // SIGKILL and hard-deadline timers are NOT unref'd: they must keep the
      // event loop alive so the kill is actually delivered before the process
      // is allowed to exit — the bug this replaces.
      const kill = setTimeout(() => signalGroup("SIGKILL"), 500);
      const finishWait = () => {
        if (done) return;
        done = true;
        clearTimeout(kill);
        clearTimeout(deadline);
        resolve();
      };
      // Absolute ceiling: even if exit never arrives (an escaped grandchild
      // holding the group open), don't hang the caller forever.
      const deadline = setTimeout(finishWait, 2_000);
      child.once("exit", finishWait);
      signalGroup("SIGTERM");
      // Race guard: if the child exited between the top check and now.
      if (child.exitCode !== null || child.signalCode !== null) finishWait();
    });

  const failAll = (error) => {
    for (const { reject } of pending.values()) reject(error);
    pending.clear();
  };

  const finish = () => {
    settled = true;
    killChild();
  };

  const closedTransportError = () => rpcError(
    `server exited before enumeration completed${stdinFailure ? ` — stdin: ${stdinFailure.message}` : ""}${stderrTail ? ` — stderr: ${stderrTail.trim().slice(0, 300)}` : ""}`,
    "transport"
  );
  const failStdin = (error) => {
    if (settled || stdinFailure) return;
    stdinFailure = error;
    // A broken write channel cannot finish the handshake. Stop the owned
    // group, then let close drain stderr before rejecting pending requests.
    signalGroup("SIGKILL");
  };

  child.stdout.setEncoding("utf8");
  child.stderr.setEncoding("utf8");
  // Write callbacks alone do not consume a Writable's asynchronous error event.
  // Keep this listener through teardown, including late errors after settle.
  child.stdin.on("error", failStdin);

  child.stdout.on("data", (chunk) => {
    stdoutBytes += Buffer.byteLength(chunk);
    if (stdoutBytes > MAX_OUTPUT_BYTES) {
      // SECURITY: past the cap the framing can no longer be trusted — fail
      // the enumeration rather than risk parsing a truncated frame.
      failAll(rpcError("server stdout exceeded the output cap", "transport"));
      finish();
      return;
    }
    if (stdinFailure) return; // Drain bounded output; failed framing cannot succeed.
    lineBuffer += chunk;
    let newline;
    while ((newline = lineBuffer.indexOf("\n")) !== -1) {
      const line = lineBuffer.slice(0, newline).trim();
      lineBuffer = lineBuffer.slice(newline + 1);
      if (!line) continue;
      let message;
      try {
        message = JSON.parse(line);
      } catch {
        // Some servers write banners/log lines to stdout. Tolerate (but
        // record) them — the JSON-RPC frames are what we're here for.
        if (warnings.length < 10) warnings.push(`non-JSON stdout line ignored: ${line.slice(0, 120)}`);
        continue;
      }
      if (message && pending.has(message.id)) {
        const { resolve, reject } = pending.get(message.id);
        pending.delete(message.id);
        if (message.error) {
          reject(rpcError(`server error: ${JSON.stringify(message.error).slice(0, 300)}`, "rpc"));
        } else {
          resolve(message.result);
        }
      }
      // Requests/notifications from the server are ignored: enumerate-only.
    }
  });

  child.stderr.on("data", (chunk) => {
    stderrBytes += Buffer.byteLength(chunk);
    if (stderrBytes <= MAX_OUTPUT_BYTES) {
      stderrTail = (stderrTail + chunk).slice(-2000);
    }
  });

  child.on("error", (error) => {
    const hint =
      error.code === "ENOENT"
        ? ` — command not found on the minimal system PATH (${MINIMAL_PATH}) or the operator's PATH`
        : "";
    failAll(rpcError(`failed to spawn server: ${error.message}${hint}`, "spawn"));
  });
  let exitDrainTimer = null;
  const failClosedTransport = () => {
    transportClosed = true;
    if (exitDrainTimer) { clearTimeout(exitDrainTimer); exitDrainTimer = null; }
    if (!settled) failAll(closedTransportError());
  };
  child.on("exit", () => {
    if (settled || transportClosed || exitDrainTimer) return;
    exitDrainTimer = setTimeout(failClosedTransport, EXIT_DRAIN_GRACE_MS);
  });
  child.on("close", failClosedTransport);

  const request = (message) =>
    new Promise((resolve, reject) => {
      if (transportClosed) { reject(closedTransportError()); return; }
      pending.set(message.id, { resolve, reject });
      if (stdinFailure) return; // The close handler will reject with stderr.
      try {
        child.stdin.write(`${JSON.stringify(message)}\n`, (error) => { if (error) failStdin(error); });
      } catch (error) { failStdin(error); }
    });

  const notify = (message) => new Promise((resolve, reject) => {
    if (transportClosed) { reject(closedTransportError()); return; }
    const token = Symbol("notification-write");
    pending.set(token, { resolve, reject });
    if (stdinFailure) return;
    try {
      child.stdin.write(`${JSON.stringify(message)}\n`, (error) => {
        if (error) failStdin(error);
        else if (pending.delete(token)) resolve();
      });
    } catch (error) { failStdin(error); }
  });

  const enumeration = (async () => {
    const initResult = await request(initializeRequest(nextId++));
    await notify(INITIALIZED_NOTIFICATION);

    const tools = [];
    const names = new Set(), cursors = new Set();
    let cursor;
    for (let page = 0; page < MAX_LIST_PAGES; page += 1) {
      const result = await request(toolsListRequest(nextId++, cursor));
      cursor = validateToolsPage(result, names);
      tools.push(...result.tools);
      if (!cursor) break;
      if (cursors.has(cursor)) throw rpcError("tools/list pagination cursor repeated", "rpc");
      cursors.add(cursor);
      if (page === MAX_LIST_PAGES - 1) {
        throw rpcError("manifest pagination limit exceeded", "transport");
      }
    }

    return normalizeManifest({
      transport: "stdio",
      target: [command, ...(args || [])].join(" "),
      initializeResult: initResult,
      tools,
      diagnostics: { warnings, stderr: stderrTail ? stderrTail.trim() : null }
    });
  })();

  let timeoutHandle;
  const timeout = new Promise((_, reject) => {
    timeoutHandle = setTimeout(
      () => reject(rpcError(`enumeration timed out after ${timeoutMs}ms`, "timeout")),
      timeoutMs
    );
  });

  try {
    return await Promise.race([enumeration, timeout]);
  } finally {
    clearTimeout(timeoutHandle);
    if (exitDrainTimer) { clearTimeout(exitDrainTimer); exitDrainTimer = null; }
    settled = true;
    transportClosed = true;
    // Release a pending handshake even when the wall-clock timeout won the
    // race, so no continuation can issue another request during teardown.
    failAll(closedTransportError());
    // Await the kill on every exit path (success, rpc failure, TIMEOUT). The
    // old code fire-and-forgot an unref'd SIGKILL timer, so on the timeout path
    // the process could exit before SIGKILL was delivered and leak the child.
    try {
      await killChildAndWait();
    } finally {
      // Reaping the leader does not close pipes inherited by an escaped
      // descendant. These are our stream handles: close them after the bounded
      // stderr drain/kill wait, without claiming to contain or reap an escapee.
      child.stdin.destroy();
      child.stdout.destroy();
      child.stderr.destroy();
      launch.cleanup();
    }
  }
}

// ---------------------------------------------------------------------------
// streamable HTTP transport
// ---------------------------------------------------------------------------

// Minimal SSE body parse: return every JSON object carried in `data:` lines.
function parseSseMessages(body) {
  const messages = [];
  for (const event of body.split(/\n\n|\r\n\r\n/)) {
    const dataLines = [];
    for (const line of event.split(/\r?\n/)) {
      if (line.startsWith("data:")) dataLines.push(line.slice(5).trimStart());
    }
    if (dataLines.length === 0) continue;
    try {
      messages.push(JSON.parse(dataLines.join("\n")));
    } catch {
      /* non-JSON SSE event — ignore */
    }
  }
  return messages;
}

// ---------------------------------------------------------------------------
// SSRF guard (implemented locally — no shared import, per the ownership rules).
//
// An MCP server *descriptor* supplies the URL. Without this, the HTTP transport
// would happily POST to http://169.254.169.254/… (cloud metadata), http://localhost,
// or any RFC1918 host — a classic SSRF pivot driven by attacker-controlled input.
// We resolve the host to its IP(s) up front, refuse loopback / private / link-local /
// ULA, and PIN the vetted IP into the request (lookup override) so a DNS-rebind
// between check and connect can't slip a private address through. Opt out with
// PKGXRAY_MCP_ALLOW_PRIVATE=1 for on-prem / testing.
// ---------------------------------------------------------------------------

function allowPrivateHosts() {
  return process.env.PKGXRAY_MCP_ALLOW_PRIVATE === "1";
}

// Is this literal IP address in a range we must never reach from an SSRF-driven
// request? Covers loopback, RFC1918, link-local (incl. the 169.254.169.254
// metadata IP), CGNAT, and their IPv6 equivalents (loopback ::1, ULA fc00::/7,
// link-local fe80::/10, and IPv4-mapped forms).
function isBlockedIp(ip) {
  return !require("./network-policy").isPublicAddress(ip);
}

function assertUrlAllowed(parsed, addresses) {
  const host = parsed.hostname.toLowerCase();
  // Belt-and-suspenders: a literal loopback hostname even if DNS is bypassed.
  if (host === "localhost" || host.endsWith(".localhost")) {
    throw rpcError("refusing to connect to a loopback host (localhost)", "ssrf");
  }
  for (const addr of addresses) {
    if (isBlockedIp(addr)) {
      throw rpcError(
        "refusing to connect to a private/loopback/link-local address (set PKGXRAY_MCP_ALLOW_PRIVATE=1 to override)",
        "ssrf"
      );
    }
  }
}

// Every operation, including session DELETE, uses the same socket-bound policy.
async function httpPostChecked(url, headers, body, timeoutMs, method = "POST") {
  const parsed = new URL(url);
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw rpcError(`unsupported URL protocol: ${parsed.protocol}`, "transport");
  }
  if (parsed.protocol === "http:" && !allowPrivateHosts()) {
    throw rpcError("refusing plain http:// (use https, or explicitly opt into a trusted private endpoint)", "ssrf");
  }
  if (!allowPrivateHosts()) {
    const literal = parsed.hostname.replace(/^\\[|\\]$/g, "");
    assertUrlAllowed(parsed, net.isIP(literal) ? [literal] : []);
  }
  let checked;
  try {
    checked = require("./network-policy").createUpstreamPolicy(parsed.origin, {
      allowPrivateUpstream: allowPrivateHosts()
    })(parsed);
  } catch (error) { throw rpcError(error.message, "ssrf"); }
  try {
    const response = await require("./http-client").requestText(checked.url, {
      transport: parsed.protocol === "https:" ? https : http, agent: false,
      lookup: checked.lookup, method, headers, body, timeoutMs, maxBytes: MAX_OUTPUT_BYTES
    });
    return { status: response.statusCode, headers: response.headers || {}, body: response.body };
  } catch (error) {
    throw rpcError(error.message, /timed out/.test(error.message) ? "timeout" :
      /non-public/.test(error.message) ? "ssrf" : "transport");
  }
}

async function httpRpc(url, message, { sessionId, protocolVersion, timeoutMs }) {
  const headers = {
    "content-type": "application/json",
    accept: "application/json, text/event-stream"
  };
  if (sessionId) headers["mcp-session-id"] = sessionId;
  if (protocolVersion) headers["mcp-protocol-version"] = protocolVersion;

  const response = await httpPostChecked(url, headers, JSON.stringify(message), timeoutMs);
  const isNotification = message.id === undefined;

  if (isNotification) {
    if (response.status >= 400) {
      throw rpcError(`notification rejected with HTTP ${response.status}`, "rpc");
    }
    return { result: null, sessionId: response.headers["mcp-session-id"] || sessionId };
  }

  if (response.status >= 400) {
    throw rpcError(`server answered HTTP ${response.status}: ${response.body.slice(0, 200)}`, "rpc");
  }

  const contentType = String(response.headers["content-type"] || "");
  let reply = null;
  if (contentType.includes("text/event-stream")) {
    reply = parseSseMessages(response.body).find((m) => m && m.id === message.id) || null;
  } else {
    try {
      reply = JSON.parse(response.body);
    } catch {
      throw rpcError("server returned a non-JSON response body", "rpc");
    }
  }
  if (!reply || reply.id !== message.id) {
    throw rpcError("server response did not answer the request", "rpc");
  }
  if (reply.error) {
    throw rpcError(`server error: ${JSON.stringify(reply.error).slice(0, 300)}`, "rpc");
  }
  return { result: reply.result, sessionId: response.headers["mcp-session-id"] || sessionId };
}

async function enumerateHttp(url, options = {}) {
  if (typeof url !== "string" || url.length === 0) throw new Error("http enumeration requires a URL");
  const deadline = Date.now() + (options.timeoutMs || DEFAULT_TIMEOUT_MS);
  const remaining = () => {
    const ms = deadline - Date.now();
    if (ms <= 0) throw rpcError("enumeration timed out", "timeout");
    return ms;
  };
  let nextId = 1, sessionId = null, protocolVersion = null;
  try {
    const init = await httpRpc(url, initializeRequest(nextId++), { timeoutMs: remaining() });
    sessionId = init.sessionId;
    const initResult = init.result || {};
    protocolVersion = typeof initResult.protocolVersion === "string" ? initResult.protocolVersion : null;
    await httpRpc(url, INITIALIZED_NOTIFICATION, { sessionId, protocolVersion, timeoutMs: remaining() });
    const tools = [];
    const names = new Set(), cursors = new Set();
    let cursor, bytes = 0;
    for (let page = 0; page < MAX_LIST_PAGES; page++) {
      const { result } = await httpRpc(url, toolsListRequest(nextId++, cursor), {
        sessionId, protocolVersion, timeoutMs: remaining()
      });
      bytes += Buffer.byteLength(JSON.stringify(result || {}));
      if (bytes > MAX_OUTPUT_BYTES) throw rpcError("aggregate manifest exceeded output cap", "transport");
      cursor = validateToolsPage(result, names);
      tools.push(...result.tools);
      if (!cursor) break;
      if (cursors.has(cursor)) throw rpcError("tools/list pagination cursor repeated", "rpc");
      cursors.add(cursor);
      if (page === MAX_LIST_PAGES - 1) throw rpcError("manifest pagination limit exceeded", "transport");
    }
    return normalizeManifest({ transport: "http", target: url, initializeResult: initResult, tools,
      diagnostics: { warnings: [] } });
  } finally {
    // Same origin/address policy as POST, within the same total deadline.
    if (sessionId && Date.now() < deadline) {
      try {
        await httpPostChecked(url, { "mcp-session-id": sessionId,
          ...(protocolVersion ? { "mcp-protocol-version": protocolVersion } : {}) },
          undefined, Math.min(2000, remaining()), "DELETE");
      } catch { /* best-effort cleanup cannot authorize any additional action */ }
    }
  }
}

// ---------------------------------------------------------------------------

// Enumerate an MCP server's tool manifest. Exactly one of:
//   enumerateMcpServer({ url })                      — streamable HTTP
//   enumerateMcpServer({ command, args })            — stdio (SPAWNS the server)
// Options: timeoutMs, cwd, extraEnv (explicit allowlist additions only).
async function enumerateMcpServer(target, options = {}) {
  if (target && typeof target.url === "string") {
    if (options.sandbox || options.sandboxRead || options.sandboxWrite || options.sandboxNetwork) {
      throw new Error("MCP OS sandbox grants apply to stdio targets only; refusing to ignore requested isolation for HTTP");
    }
    return enumerateHttp(target.url, options);
  }
  if (target && typeof target.command === "string") {
    return enumerateStdio(target.command, target.args || [], options);
  }
  throw new Error("enumerateMcpServer requires { url } or { command, args }");
}

module.exports = {
  enumerateMcpServer,
  // Exported for tests and for the audit layer's evidence shaping.
  normalizeManifest,
  normalizeTool,
  validateToolsPage,
  parseSseMessages,
  resolveCommand,
  scrubbedEnv,
  isAllowedEnvOverride,
  // Exported for the SSRF-guard regression tests.
  isBlockedIp,
  MINIMAL_PATH,
  PROTOCOL_VERSION,
  MAX_OUTPUT_BYTES,
  DEFAULT_TIMEOUT_MS
};
