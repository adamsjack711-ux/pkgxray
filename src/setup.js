"use strict";

const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const crypto = require("node:crypto");
const { runDemo } = require("./demo");
const { enumerateMcpServer } = require("./mcp-client");

const HOSTED_URL = "https://mcp.pkgxray.ca/mcp";
const SERVER = path.resolve(__dirname, "../bin/mcp-server.js");
const hash = value => crypto.createHash("sha256").update(value).digest("hex");
const equal = (a, b) => JSON.stringify(a) === JSON.stringify(b);
const object = value => value !== null && typeof value === "object" && !Array.isArray(value);

function parseSetupArgs(argv) {
  const result = { command: argv[0], format: "markdown" };
  const values = { "--mode": "mode", "--client": "client", "--connection": "connection", "--project": "project", "--format": "format" };
  for (let i = 1; i < argv.length; i++) {
    const flag = argv[i];
    if (values[flag]) {
      if (!argv[i + 1] || argv[i + 1].startsWith("--")) throw new Error(`Missing value for ${flag}`);
      result[values[flag]] = argv[++i];
    } else if (flag === "--yes") result.yes = true;
    else if (flag === "--dry-run") result.dryRun = true;
    else if (flag === "--undo") result.undo = true;
    else if (flag === "--help" || flag === "-h") result.help = true;
    else throw new Error(`Unsupported ${result.command} option: ${flag}`);
  }
  for (const [key, choices] of Object.entries({ mode: ["cli", "mcp", "both"], client: ["cursor", "vscode", "claude", "claude-code", "manual"], connection: ["local", "hosted"], format: ["markdown", "json"] })) {
    if (result[key] && !choices.includes(result[key])) throw new Error(`--${key} must be ${choices.join(", ")}`);
  }
  if (result.command === "doctor" && (result.yes || result.undo || result.mode || result.client || result.connection)) throw new Error("doctor is read-only; use --project and --format only");
  if (result.undo && result.dryRun) throw new Error("Use setup --undo without --dry-run");
  return result;
}

function context(options = {}, injected = {}) {
  const home = fs.realpathSync(injected.home || os.homedir());
  const project = fs.realpathSync(path.resolve(options.project || process.cwd()));
  if (!fs.statSync(project).isDirectory()) throw new Error("--project must be a directory");
  return { ...injected, home, project, platform: injected.platform || process.platform,
    appData: injected.appData || process.env.APPDATA,
    state: path.join(home, ".config", "pkgxray", "setup") };
}

function planSetup(options, ctx) {
  const client = options.client || "manual";
  const connection = options.connection || "local";
  let target = null;
  let root = "mcpServers";
  if (client === "cursor") target = path.join(ctx.home, ".cursor", "mcp.json");
  if (client === "claude-code") target = path.join(ctx.home, ".claude.json");
  if (client === "vscode") { target = path.join(ctx.project, ".vscode", "mcp.json"); root = "servers"; }
  if (client === "claude" && connection === "local") {
    if (ctx.platform === "darwin") target = path.join(ctx.home, "Library", "Application Support", "Claude", "claude_desktop_config.json");
    else if (ctx.platform === "win32" && ctx.appData) target = path.join(ctx.appData, "Claude", "claude_desktop_config.json");
    else throw new Error("Automatic Claude Desktop configuration supports macOS and Windows; choose manual on this platform");
  }
  if (!options.undo && connection === "local" && (ctx.project === ctx.home || ctx.project === path.parse(ctx.project).root)) {
    throw new Error("Choose a project directory with --project; setup will not grant access to your entire home or filesystem");
  }
  if (!options.undo && connection === "local" && ctx.project.includes(path.delimiter)) throw new Error("The project path contains the MCP root-list separator; choose a directory without that character");
  if (!options.undo && connection === "local" && SERVER.split(path.sep).includes("_npx")) {
    throw new Error("This installation is in a temporary npx cache. Install pkgxray in a stable location before configuring local MCP, or choose hosted");
  }
  const entry = connection === "hosted" ? { url: HOSTED_URL } : {
    command: process.execPath, args: [SERVER],
    env: { PKGXRAY_MCP_ALLOWED_ROOTS: ctx.project, PKGXRAY_VM_TESTS: "0" }
  };
  if (client === "vscode") entry.type = connection === "hosted" ? "http" : "stdio";
  if (client === "claude-code") entry.type = connection === "hosted" ? "http" : "stdio";
  return { client, connection, target, root, entry,
    instructions: client === "claude" && connection === "hosted"
      ? `Add a custom connector in Claude's settings using ${HOSTED_URL}. Availability depends on your Claude plan and organization.`
      : target ? "Reload the client after saving. The client must approve and connect to pkgxray."
        : "Copy the pkgxray entry into your client's MCP configuration." };
}

// Do not follow configuration links or replace special files. Parents are
// checked again before writing; concurrent file edits are detected by bytes.
function checkPath(file) {
  let part = path.resolve(file);
  while (true) {
    try { if (fs.lstatSync(part).isSymbolicLink()) throw new Error(`Refusing symbolic link: ${part}`); }
    catch (error) { if (error.code !== "ENOENT") throw error; }
    const parent = path.dirname(part);
    if (parent === part) break;
    part = parent;
  }
}

function readText(file) {
  checkPath(file);
  let fd;
  try {
    fd = fs.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0));
    const stat = fs.fstatSync(fd);
    if (!stat.isFile() || stat.size > 1024 * 1024) throw new Error("Configuration must be a regular file smaller than 1 MiB");
    return fs.readFileSync(fd, "utf8");
  } catch (error) { if (error.code === "ENOENT") return null; throw error; }
  finally { if (fd !== undefined) fs.closeSync(fd); }
}

function parseConfig(text) {
  if (text === null) return {};
  let data;
  try { data = JSON.parse(text); } catch { throw new Error("Configuration is not strict JSON (comments are not supported). Use --client manual to merge the entry yourself; no changes were made"); }
  if (!object(data)) throw new Error("Configuration must be a JSON object");
  return data;
}

function atomicWrite(file, text, expected) {
  checkPath(file);
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  checkPath(file);
  const temp = `${file}.${crypto.randomUUID()}.tmp`;
  try {
    fs.writeFileSync(temp, text, { flag: "wx", mode: 0o600 });
    if (readText(file) !== expected) throw new Error("Configuration changed during setup; retry after checking the file");
    fs.renameSync(temp, file);
  } finally { try { fs.unlinkSync(temp); } catch (error) { if (error.code !== "ENOENT") throw error; } }
}

function receiptPath(plan, ctx) { return path.join(ctx.state, `${hash(plan.target)}.json`); }

function withLock(ctx, fn) {
  checkPath(ctx.state);
  fs.mkdirSync(ctx.state, { recursive: true, mode: 0o700 });
  fs.chmodSync(ctx.state, 0o700);
  const lock = path.join(ctx.state, "active.lock");
  let fd;
  try { fd = fs.openSync(lock, "wx", 0o600); }
  catch (error) { if (error.code === "EEXIST") throw new Error(`Another setup may be running. If it stopped, remove ${lock} after checking`); throw error; }
  try { return fn(); } finally { fs.closeSync(fd); fs.unlinkSync(lock); }
}

function applyPlan(plan, ctx) {
  if (!plan.target) throw new Error("Manual setup does not write configuration");
  return withLock(ctx, () => {
    const before = readText(plan.target);
    const data = parseConfig(before);
    if (data[plan.root] !== undefined && !object(data[plan.root])) throw new Error(`${plan.root} must be an object`);
    data[plan.root] ||= {};
    if (equal(data[plan.root].pkgxray, plan.entry)) return "Already configured; no changes made.";
    const receipt = receiptPath(plan, ctx);
    if (readText(receipt) !== null) throw new Error("A previous setup backup exists for this client. Run setup --undo with the same --client and --project first");
    const after = JSON.stringify({ ...data, [plan.root]: { ...data[plan.root], pkgxray: plan.entry } }, null, 2) + "\n";
    // Persist recovery information BEFORE changing the client configuration.
    atomicWrite(receipt, JSON.stringify({ target: plan.target, root: plan.root, before, afterHash: hash(after), entry: plan.entry }), null);
    atomicWrite(plan.target, after, before);
    return "Saved pkgxray configuration. A private backup is available through setup --undo.";
  });
}

function undoPlan(plan, ctx) {
  if (!plan.target) throw new Error("Choose the client whose configuration should be restored");
  return withLock(ctx, () => {
    const file = receiptPath(plan, ctx);
    const raw = readText(file);
    if (raw === null) throw new Error("No setup backup exists for this client and project");
    const saved = JSON.parse(raw);
    if (saved.target !== plan.target || saved.root !== plan.root || !(saved.before === null || typeof saved.before === "string")) throw new Error("Invalid setup backup");
    const current = readText(plan.target);
    let restored = saved.before;
    if (current !== saved.before && hash(current || "") !== saved.afterHash) {
      const data = parseConfig(current);
      if (!equal(data[saved.root]?.pkgxray, saved.entry)) throw new Error("The pkgxray entry changed after setup; undo stopped to preserve your edits");
      const old = parseConfig(saved.before);
      if (Object.hasOwn(old[saved.root] || {}, "pkgxray")) data[saved.root].pkgxray = old[saved.root].pkgxray;
      else delete data[saved.root].pkgxray;
      if (!Object.keys(data[saved.root]).length && !Object.hasOwn(old, saved.root)) delete data[saved.root];
      restored = JSON.stringify(data, null, 2) + "\n";
    }
    if (current !== restored) {
      if (restored === null) { if (readText(plan.target) !== current) throw new Error("Configuration changed during undo"); fs.unlinkSync(plan.target); }
      else atomicWrite(plan.target, restored, current);
    }
    fs.unlinkSync(file);
    return "Restored the previous pkgxray entry; unrelated changes were preserved.";
  });
}

async function verifyLocal(ctx) {
  const manifest = await enumerateMcpServer({ command: process.execPath, args: [SERVER] }, {
    cwd: ctx.project, timeoutMs: 10000,
    extraEnv: { PKGXRAY_MCP_ALLOWED_ROOTS: ctx.project, PKGXRAY_VM_TESTS: "0" }
  });
  if (!manifest.tools?.length || manifest.tools.some(tool => tool.name === "scan_npm_package_in_vm")) throw new Error("Unexpected local MCP tool manifest");
  return `${manifest.tools.length} tools available; initialize and tools/list passed`;
}

async function doctor(options = {}, injected = {}) {
  const ctx = context(options, injected);
  const checks = [{ name: "Node.js", ok: Number(process.versions.node.split(".")[0]) >= 18, detail: process.version },
    { name: "Platform", ok: true, detail: `${ctx.platform}/${process.arch}` },
    { name: "Project", ok: true, detail: ctx.project }];
  const start = performance.now();
  const demo = runDemo();
  const verdicts = demo.examples.map(item => item.report.verdict);
  checks.push({ name: "Offline scanner demo", ok: ["safe", "review", "block"].every(v => verdicts.includes(v)), detail: verdicts.join(", "), durationMs: Math.round(performance.now() - start) });
  try { checks.push({ name: "Local MCP self-test", ok: true, detail: await (ctx.verify || verifyLocal)(ctx) }); }
  catch (error) { checks.push({ name: "Local MCP self-test", ok: false, detail: error.message }); }
  return { ok: checks.every(check => check.ok), checks,
    demo: demo.examples.map(item => ({ verdict: item.report.verdict, title: item.title, nextStep: item.nextStep })),
    vm: "Optional and experimental; not enabled or validated by setup. Standard scanning needs no VM.",
    client: "This checks the server, not the connection inside your MCP client." };
}

async function runSetup(options = {}, injected = {}) {
  const ctx = context(options, injected);
  const write = ctx.write || (text => process.stdout.write(text + "\n"));
  const interactive = !options.yes && !options.dryRun && options.format !== "json" && (ctx.ask || process.stdin.isTTY);
  let rl;
  const ask = ctx.ask || (async question => {
    rl ||= require("node:readline/promises").createInterface({ input: process.stdin, output: process.stdout });
    return rl.question(question);
  });
  async function choose(label, choices, fallback) {
    if (!interactive) return fallback;
    const answer = (await ask(`${label} (${choices.join("/")}) [${fallback}]: `)).trim().toLowerCase() || fallback;
    if (!choices.includes(answer)) throw new Error(`Choose one of: ${choices.join(", ")}`);
    return answer;
  }
  try {
    const selected = { ...options };
    if (selected.undo) {
      selected.client ||= await choose("Client to restore", ["cursor", "vscode", "claude", "claude-code"], "vscode");
      if (!options.client && !interactive) throw new Error("setup --undo requires --client");
      // Undo does not require the original launcher or project access grant.
      const plan = planSetup({ ...selected, connection: "hosted" }, ctx);
      if (selected.client === "claude") Object.assign(plan, planSetup({ ...selected, connection: "local" }, ctx));
      if (!selected.yes && (!interactive || (await ask(`Restore pkgxray in ${plan.target}? [y/N]: `)).trim().toLowerCase() !== "y")) return { status: "cancelled" };
      return { status: "undone", message: undoPlan(plan, ctx) };
    }
    selected.mode ||= await choose("Use pkgxray through", ["cli", "mcp", "both"], "both");
    let plan;
    if (selected.mode !== "cli") {
      selected.client ||= await choose("MCP client", ["cursor", "vscode", "claude", "claude-code", "manual"], "manual");
      selected.connection ||= await choose("MCP connection", ["local", "hosted"], "local");
      if (selected.connection === "local" && !selected.project && interactive) {
        const project = (await ask(`Project folder pkgxray may read [${ctx.project}]: `)).trim() || ctx.project;
        ctx.project = fs.realpathSync(path.resolve(project));
        if (!fs.statSync(ctx.project).isDirectory()) throw new Error("Project must be a directory");
        selected.project = ctx.project;
      }
      plan = planSetup(selected, ctx);
      if (options.format !== "json") write(`Destination: ${plan.target || "manual configuration"}\n${selected.client === "claude" && selected.connection === "hosted" ? HOSTED_URL : JSON.stringify({ [plan.root]: { pkgxray: plan.entry } }, null, 2)}\n${plan.instructions}`);
    }
    const health = await doctor(selected, ctx);
    if (plan?.connection === "hosted" && !selected.dryRun) {
      try {
        const manifest = await (ctx.verifyHosted || (() => enumerateMcpServer({ url: HOSTED_URL }, { timeoutMs: 10000 })))();
        if (!manifest.tools?.length) throw new Error("Hosted MCP returned no tools");
        health.checks.push({ name: "Hosted MCP self-test", ok: true, detail: `${manifest.tools.length} tools available; initialize and tools/list passed` });
      } catch (error) { health.ok = false; health.checks.push({ name: "Hosted MCP self-test", ok: false, detail: error.message }); }
    }
    if (!health.ok) return { status: "failed", health, plan };
    let message = "No client configuration changed.";
    let status = "preview";
    if (plan?.target && !selected.dryRun) {
      if (selected.yes && (!options.mode || !options.client || !options.connection || (selected.connection === "local" && !options.project))) throw new Error("Noninteractive writes require --mode, --client, --connection, --yes, and --project for local MCP");
      const approved = selected.yes || (interactive && (await ask(`Save the pkgxray entry to ${plan.target}? [y/N]: `)).trim().toLowerCase() === "y");
      if (approved) { message = applyPlan(plan, ctx); status = "configured"; }
    }
    if (selected.mode === "cli") status = "ready";
    return { status, message, health, plan, next: plan ? plan.instructions : "Try pkgxray demo, then pkgxray guard npm:<package>@<exact-version>.",
      note: "Local MCP uses this installation's absolute paths. Rerun setup if Node or pkgxray moves. Hosted MCP receives submitted source; it does not run VM scans." };
  } finally { if (rl) rl.close(); }
}

function renderSetup(result) {
  const lines = [`pkgxray: ${result.status || (result.ok ? "checks passed" : "checks failed")}`];
  if (result.message) lines.push(result.message);
  const health = result.health || result;
  for (const check of health.checks || []) lines.push(`${check.ok ? "PASS" : "FAIL"} ${check.name}: ${check.detail}${check.durationMs === undefined ? "" : ` (${check.durationMs} ms)`}`);
  if (result.health) for (const item of health.demo || []) lines.push(`${item.verdict.toUpperCase()} demo: ${item.title}. ${item.nextStep}`);
  for (const value of [health.vm, health.client, result.next, result.note]) if (value) lines.push(value);
  return lines.join("\n");
}

module.exports = { parseSetupArgs, context, planSetup, applyPlan, undoPlan, doctor, runSetup, renderSetup, HOSTED_URL };
