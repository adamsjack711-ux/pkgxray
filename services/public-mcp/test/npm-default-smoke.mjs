import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const work = mkdtempSync(join(tmpdir(), 'pkgxray-npm-default-'));
const encode = request => JSON.stringify({ jsonrpc: '2.0', ...request });
try {
  const env = { ...process.env, npm_config_cache: join(work, 'cache'), PKGXRAY_JEV: '0' };
  const args = ['--yes', 'pkgxray'];
  function run(argv, input) {
    const result = spawnSync('npx', [...args, ...argv], { cwd: work, env, input, encoding: 'utf8',
      timeout: 90000, maxBuffer: 1024 * 1024 });
    assert.ifError(result.error);
    assert.equal(result.status, 0, result.stderr);
    return result.stdout.trim();
  }
  const launcher = run(['--version']);
  assert.match(launcher, /^\d+\.\d+\.\d+$/);
  const auditTool = 'audit_agent_extension_supply_chain';
  const messages = [
    { id: 1, method: 'initialize', params: {
      protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'pkgxray-npm-smoke', version: '1' },
    } },
    { method: 'notifications/initialized' },
    { id: 2, method: 'tools/list' },
    { id: 3, method: 'tools/call', params: {
      name: auditTool,
      arguments: { sourceFiles: { 'index.js': 'module.exports = 42;' }, jevReview: 'preview' },
    } },
  ];
  const replies = run(['mcp-server'], messages.map(encode).join('\n') + '\n')
    .split('\n').map(line => JSON.parse(line));
  assert.equal(replies.length, 3);
  const byId = new Map(replies.map(reply => [reply.id, reply]));
  const initialized = byId.get(1)?.result;
  assert.equal(initialized?.serverInfo?.name, 'pkgxray');
  assert.equal(initialized.protocolVersion, '2025-11-25');
  const tools = byId.get(2)?.result?.tools.map(tool => tool.name);
  for (const name of [auditTool, 'guard_agent_extension_install', 'audit_lockfile_supply_chain']) {
    assert.ok(tools?.includes(name), `Missing MCP tool ${name}`);
  }
  assert.ok(!tools.includes('triage_lockfile_supply_chain'), 'Write tool exposed by default');
  const audit = byId.get(3)?.result;
  assert.ok(audit && !audit.isError, 'MCP audit failed');
  assert.equal(audit.structuredContent?.verdict, 'review');
  assert.equal(audit.structuredContent.jevReview?.status, 'preview');
  console.log(`Fresh npm install of pkgxray ${launcher} discovered ${tools.length} local MCP tools and returned REVIEW on the smoke fixture.`);
} finally {
  rmSync(work, { recursive: true, force: true });
}
