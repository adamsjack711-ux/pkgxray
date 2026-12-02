"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const { context, planSetup, applyPlan, undoPlan, runSetup, doctor, parseSetupArgs } = require("../src/setup");

function fixture(t) {
  const home = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "pkgxray-setup-")));
  const project = path.join(home, "project");
  fs.mkdirSync(project);
  t.after(() => fs.rmSync(home, { recursive: true, force: true }));
  return context({ project }, { home, verify: async () => "fixture verification", write: () => {} });
}
function seed(plan, text) { fs.mkdirSync(path.dirname(plan.target), { recursive: true }); fs.writeFileSync(plan.target, text); }

test("client formats restrict local roots and disable inherited VM opt-in", t => {
  const ctx = fixture(t);
  const vscode = planSetup({ client: "vscode" }, ctx);
  assert.equal(vscode.root, "servers");
  assert.equal(vscode.entry.type, "stdio");
  assert.equal(vscode.entry.command, process.execPath);
  assert.equal(vscode.entry.env.PKGXRAY_VM_TESTS, "0");
  assert.equal(vscode.entry.env.PKGXRAY_MCP_ALLOWED_ROOTS, ctx.project);
  const cursor = planSetup({ client: "cursor", connection: "hosted" }, ctx);
  assert.equal(cursor.root, "mcpServers");
  assert.equal(cursor.entry.url, "https://mcp.pkgxray.ca/mcp");
  assert.equal(cursor.entry.type, undefined);
  assert.equal(planSetup({ client: "claude", connection: "hosted" }, ctx).target, null);
  assert.throws(() => planSetup({}, { ...ctx, project: ctx.home }), /entire home/);
  assert.throws(() => planSetup({}, { ...ctx, project: `${ctx.project}${path.delimiter}other` }), /separator/);
});

test("apply preserves unrelated servers and undo restores original bytes", t => {
  const ctx = fixture(t), plan = planSetup({ client: "vscode" }, ctx);
  const before = '{ "servers": { "other": { "url": "https://example.com", "headers": {"Authorization":"secret-fixture"} } }, "inputs": [] }\n';
  seed(plan, before);
  applyPlan(plan, ctx);
  const saved = JSON.parse(fs.readFileSync(plan.target, "utf8"));
  assert.deepEqual(saved.servers.other, JSON.parse(before).servers.other);
  assert.deepEqual(saved.inputs, []);
  undoPlan(plan, ctx);
  assert.equal(fs.readFileSync(plan.target, "utf8"), before);
});

test("Claude Code setup updates only its user MCP entry and supports undo", t => {
  const ctx = fixture(t), plan = planSetup({ client: "claude-code" }, ctx);
  assert.equal(plan.target, path.join(ctx.home, ".claude.json"));
  assert.equal(plan.entry.type, "stdio");
  const before = JSON.stringify({ projects: { fixture: { enabledMcpjsonServers: ["other"] } }, mcpServers: { pkgxray: { command: "old" }, other: { url: "https://example.com" } } });
  seed(plan, before); applyPlan(plan, ctx);
  const updated = JSON.parse(fs.readFileSync(plan.target, "utf8"));
  assert.deepEqual(updated.projects, JSON.parse(before).projects);
  assert.deepEqual(updated.mcpServers.other, JSON.parse(before).mcpServers.other);
  assert.deepEqual(updated.mcpServers.pkgxray, plan.entry);
  undoPlan(plan, ctx);
  assert.equal(fs.readFileSync(plan.target, "utf8"), before);
  assert.equal(planSetup({ client: "claude-code", connection: "hosted" }, ctx).entry.type, "http");
});

test("undo preserves subsequent unrelated edits and restores an older pkgxray entry", t => {
  const ctx = fixture(t), plan = planSetup({ client: "vscode" }, ctx);
  seed(plan, JSON.stringify({ servers: { pkgxray: { command: "previous" } } }));
  applyPlan(plan, ctx);
  const changed = JSON.parse(fs.readFileSync(plan.target, "utf8"));
  changed.servers.added = { command: "keep" }; changed.editorSetting = true;
  fs.writeFileSync(plan.target, JSON.stringify(changed));
  undoPlan(plan, ctx);
  const restored = JSON.parse(fs.readFileSync(plan.target, "utf8"));
  assert.deepEqual(restored.servers, { pkgxray: { command: "previous" }, added: { command: "keep" } });
  assert.equal(restored.editorSetting, true);
});

test("undo refuses to overwrite a subsequently edited pkgxray entry", t => {
  const ctx = fixture(t), plan = planSetup({ client: "cursor" }, ctx);
  applyPlan(plan, ctx);
  const changed = JSON.parse(fs.readFileSync(plan.target, "utf8"));
  changed.mcpServers.pkgxray.command = "user-edit";
  fs.writeFileSync(plan.target, JSON.stringify(changed));
  assert.throws(() => undoPlan(plan, ctx), /entry changed/);
  assert.equal(JSON.parse(fs.readFileSync(plan.target, "utf8")).mcpServers.pkgxray.command, "user-edit");
});

test("new configuration can be undone and setup is idempotent", t => {
  const ctx = fixture(t), plan = planSetup({ client: "cursor" }, ctx);
  applyPlan(plan, ctx);
  assert.match(applyPlan(plan, ctx), /Already configured/);
  undoPlan(plan, ctx);
  assert.equal(fs.existsSync(plan.target), false);
});

test("JSONC, malformed server maps, and symlinks are rejected without changes", t => {
  const ctx = fixture(t), plan = planSetup({ client: "vscode" }, ctx);
  for (const text of ['{ // comment\n "servers": {} }', '{"servers":[]}']) {
    seed(plan, text); assert.throws(() => applyPlan(plan, ctx));
    assert.equal(fs.readFileSync(plan.target, "utf8"), text);
  }
  fs.unlinkSync(plan.target);
  const outside = path.join(ctx.home, "outside.json"); fs.writeFileSync(outside, "{}");
  fs.symlinkSync(outside, plan.target);
  assert.throws(() => applyPlan(plan, ctx), /symbolic link/);
  assert.equal(fs.readFileSync(outside, "utf8"), "{}");
});

test("a parent symlink and a setup lock prevent mutation", t => {
  const ctx = fixture(t), plan = planSetup({ client: "cursor" }, ctx);
  fs.symlinkSync(ctx.project, path.dirname(plan.target), "dir");
  assert.throws(() => applyPlan(plan, ctx), /symbolic link/);
  fs.unlinkSync(path.dirname(plan.target));
  fs.writeFileSync(path.join(ctx.state, "active.lock"), "busy");
  assert.throws(() => applyPlan(plan, ctx), /Another setup/);
  assert.equal(fs.existsSync(plan.target), false);
});

test("an interrupted write can recover from its prepared backup", t => {
  const ctx = fixture(t), plan = planSetup({ client: "vscode" }, ctx);
  const original = '{"servers":{"keep":{"command":"keep"}}}'; seed(plan, original);
  applyPlan(plan, ctx);
  // Simulate the client write never having happened, with backup persisted.
  fs.writeFileSync(plan.target, original);
  undoPlan(plan, ctx);
  assert.equal(fs.readFileSync(plan.target, "utf8"), original);
});

test("dry run and declined consent never write configuration or backups", async t => {
  const ctx = fixture(t), project = ctx.project;
  const preview = await runSetup({ mode: "both", client: "vscode", connection: "local", project, dryRun: true }, ctx);
  assert.equal(preview.status, "preview");
  assert.equal(fs.existsSync(preview.plan.target), false);
  const declined = await runSetup({ mode: "mcp", client: "vscode", connection: "local", project }, { ...ctx, ask: async () => "n" });
  assert.equal(declined.status, "preview");
  assert.equal(fs.existsSync(ctx.state), false);
});

test("guided setup can save and undo only after explicit consent", async t => {
  const ctx = fixture(t);
  const answers = ["both", "vscode", "local", "y"];
  const result = await runSetup({ project: ctx.project }, { ...ctx, ask: async () => answers.shift() });
  assert.equal(result.status, "configured");
  const undone = await runSetup({ undo: true, client: "vscode", project: ctx.project, yes: true }, ctx);
  assert.equal(undone.status, "undone");
  assert.equal(fs.existsSync(result.plan.target), false);
});

test("failed self-test blocks mutation; doctor is read-only", async t => {
  const ctx = fixture(t);
  const result = await runSetup({ mode: "both", client: "vscode", connection: "local", project: ctx.project, yes: true }, { ...ctx, verify: async () => { throw new Error("unavailable"); } });
  assert.equal(result.status, "failed");
  assert.equal(fs.existsSync(result.plan.target), false);
  const health = await doctor({ project: ctx.project }, ctx);
  assert.equal(health.ok, true);
  assert.equal(fs.existsSync(ctx.state), false);
});

test("hosted setup verifies connectivity before saving and dry run stays offline", async t => {
  const ctx = fixture(t);
  const options = { mode: "mcp", client: "cursor", connection: "hosted", project: ctx.project, yes: true };
  let calls = 0;
  const verifyHosted = async () => { calls++; throw new Error("offline"); };
  const preview = await runSetup({ ...options, dryRun: true }, { ...ctx, verifyHosted });
  assert.equal(preview.status, "preview"); assert.equal(calls, 0);
  const failed = await runSetup(options, { ...ctx, verifyHosted });
  assert.equal(failed.status, "failed"); assert.equal(calls, 1);
  assert.equal(fs.existsSync(failed.plan.target), false);
  const success = await runSetup(options, { ...ctx, verifyHosted: async () => ({ tools: [{ name: "fixture" }] }) });
  assert.equal(success.status, "configured");
  undoPlan(success.plan, ctx);
});

test("setup backups are private and previews never reveal other clients' secrets", async t => {
  const ctx = fixture(t), plan = planSetup({ client: "cursor" }, ctx);
  seed(plan, JSON.stringify({ mcpServers: { other: { env: { API_KEY: "private-fixture" } } } }));
  const output = [];
  await runSetup({ mode: "mcp", client: "cursor", connection: "local", project: ctx.project, dryRun: true }, { ...ctx, write: line => output.push(line) });
  assert.equal(output.join("\n").includes("private-fixture"), false);
  applyPlan(plan, ctx);
  if (process.platform !== "win32") {
    assert.equal(fs.statSync(ctx.state).mode & 0o777, 0o700);
    for (const file of fs.readdirSync(ctx.state)) assert.equal(fs.statSync(path.join(ctx.state, file)).mode & 0o777, 0o600);
  }
  undoPlan(plan, ctx);
});

test("noninteractive mutation requires fully specified choices", async t => {
  const ctx = fixture(t);
  await assert.rejects(runSetup({ mode: "mcp", client: "cursor", yes: true, project: ctx.project }, ctx), /Noninteractive writes/);
  assert.equal(fs.existsSync(ctx.state), false);
  assert.throws(() => parseSetupArgs(["setup", "--connection", "magic"]), /--connection must/);
  assert.throws(() => parseSetupArgs(["setup", "--mode"]), /Missing value/);
  assert.throws(() => parseSetupArgs(["doctor", "--yes"]), /read-only/);
});

test("CLI doctor runs the real MCP handshake and demo without configuration writes", t => {
  const ctx = fixture(t);
  const result = spawnSync(process.execPath, [path.resolve(__dirname, "../bin/audit.js"), "doctor", "--project", ctx.project, "--format", "json"], { encoding: "utf8", timeout: 20000 });
  assert.equal(result.status, 0, result.stderr || result.stdout);
  const health = JSON.parse(result.stdout);
  assert.equal(health.ok, true);
  assert.match(health.checks.find(check => check.name === "Local MCP self-test").detail, /tools available/);
  assert.deepEqual(fs.readdirSync(ctx.project), []);
});
