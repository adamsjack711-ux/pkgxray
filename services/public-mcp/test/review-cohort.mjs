import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

// These versions were selected before running the cohort. Run against a live
// service on demand so that changes in advisory data stay visible.
const ordinary = [
  ['ms', '2.1.3'], ['picocolors', '1.1.1'], ['is-number', '7.0.0'],
  ['yocto-queue', '1.1.1'], ['kleur', '4.1.5'],
];
const endpoint = 'https://mcp.pkgxray.ca/mcp';
const clientVersion = '1.6.3';
const audit = 'audit_agent_extension_supply_chain';
const metadata = 'check_npm_package_metadata';
const guard = 'guard_agent_extension_install';
const call = (name, args) => ({
  jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args },
});
function report(reply) {
  assert.equal(reply.id, 1);
  assert.ok(reply.result?.structuredContent && !reply.result.isError, 'MCP call returned no structured report');
  return reply.result.structuredContent;
}
async function hosted(name, args) {
  const response = await fetch(endpoint, {
    method: 'POST', redirect: 'error', signal: AbortSignal.timeout(15000),
    headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream' },
    body: JSON.stringify(call(name, args)),
  });
  assert.equal(response.status, 200, `Hosted MCP returned HTTP ${response.status}`);
  const result = report(await response.json());
  assert.equal(result.installationApproved, false);
  return result;
}
function local(work, reference, args = {}) {
  const result = spawnSync('npx', ['--yes', '--package', `pkgxray@${clientVersion}`, 'pkgxray', 'mcp-server'], {
    cwd: work, env: { ...process.env, PKGXRAY_JEV: '0' }, encoding: 'utf8',
    input: JSON.stringify(call(guard, { reference, ...args })) + '\n',
    timeout: 45000, maxBuffer: 4 * 1024 * 1024,
  });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr);
  return report(JSON.parse(result.stdout.trim()));
}
function summary(result) {
  assert.ok(['safe', 'review', 'block'].includes(result.report?.verdict), 'Local guard returned no verdict');
  return {
    verdict: result.report?.verdict, decision: result.decision,
    holdReasons: result.assessment?.authorization?.mandatoryHoldReasons ?? [],
    reviewSteps: (result.reviewPlan?.steps ?? []).map(({ id }) => id),
    findings: (result.report?.findings ?? []).map(({ category, severity, file, line }) => ({ category, severity, file, line })),
  };
}

const work = mkdtempSync(join(tmpdir(), 'pkgxray-review-cohort-'));
try {
  const startedAt = new Date().toISOString();
  const snippet = await hosted(audit, { packageName: 'caller-supplied label',
    sourceFiles: { 'index.js': 'module.exports = 42;' }, jevReview: 'preview' });
  assert.equal(snippet.verdict, 'review');
  assert.deepEqual(snippet.nextCheck?.mcp, { tool: metadata, requiredArguments: ['name', 'version'] });

  const results = [];
  for (const [name, version] of ordinary) {
    const result = await hosted(metadata, { name, version });
    assert.equal(result.verdict, 'review');
    assert.equal(result.checks.registry, 'completed');
    assert.equal(result.checks.vulnerabilities, 'completed');
    const reference = `npm:${name}@${version}`;
    assert.deepEqual(result.nextCheck?.mcp, { tool: guard, arguments: { reference } });
    results.push({ reference, hosted: result.verdict, local: summary(local(work, reference)) });
  }

  const blocked = await hosted(metadata, { name: 'lodash', version: '4.17.20' });
  assert.equal(blocked.verdict, 'block');
  assert.ok(blocked.advisories.length > 0);
  assert.equal(blocked.nextCheck, undefined);
  const missing = await hosted(metadata, { name: 'ms', version: '99999.0.0' });
  assert.equal(missing.verdict, 'review');
  assert.equal(missing.checks.registry, 'unavailable');
  assert.equal(missing.nextCheck?.kind, 'confirm-npm-identity');
  assert.equal(missing.nextCheck.mcp, undefined);

  const incomplete = summary(local(work, 'npm:ms@2.1.3', { sourceScan: false, vulnerabilityCheck: false }));
  assert.equal(incomplete.decision, 'review', 'An incomplete check must still need review');
  assert.ok(incomplete.holdReasons.includes('incomplete-source-scan'));
  console.log(JSON.stringify({ startedAt, endpoint, clientVersion, results, controls: {
    snippet: { verdict: snippet.verdict, nextCheck: snippet.nextCheck.kind },
    blocked: { verdict: blocked.verdict, advisoryCount: blocked.advisories.length },
    missingVersion: { verdict: missing.verdict, nextCheck: missing.nextCheck.kind },
    incomplete,
  } }, null, 2));
} finally {
  rmSync(work, { recursive: true, force: true });
}
