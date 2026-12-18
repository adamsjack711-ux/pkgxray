import test from 'node:test';
import assert from 'node:assert/strict';
import worker from '../src/index.mjs';
import { runSmoke } from './smoke.mjs';
const endpoint = 'https://mcp.pkgxray.ca/mcp';
const env = { PUBLIC_ORIGIN: 'https://mcp.pkgxray.ca', MCP_RATE_LIMITER: { limit: async () => ({ success: true }) }, SCAN_RATE_LIMITER: { limit: async () => ({ success: true }) } };
test('monitor exercises the public protocol and negative cases without external metadata', async () => {
  const r = await runSmoke(endpoint, { metadata: false, fetcher: (url, options) => worker.fetch(new Request(url, options), env) });
  assert.equal(r.passed, true, JSON.stringify(r.checks)); assert.equal(r.checks.length, 12);
});
test('monitor fails closed for redirects, oversized and malformed responses', async () => {
  for (const response of [new Response('', { status: 302, headers: { location: 'https://other.invalid' } }), new Response('x'.repeat(256 * 1024 + 1)), new Response('not json')]) {
    const r = await runSmoke(endpoint, { fetcher: async (_url, options) => { assert.equal(options.redirect, 'manual'); return response; } });
    assert.equal(r.passed, false); assert.equal(r.checks.length, 1);
  }
});
test('monitor deadlines cancel stalled response bodies and never mark them passed', async () => {
  let cancelled = false;
  const r = await runSmoke(endpoint, { timeoutMs: 20, fetcher: async () => new Response(new ReadableStream({ cancel() { cancelled = true; } })) });
  assert.equal(r.passed, false); assert.match(r.checks[0].error, /deadline/); assert.equal(cancelled, true);
});
test('live monitor checks the Rust engine and the copyable commands independently of protected email', async () => {
  const website = 'https://pkgxray.ca/';
  const command = '<code id="scan-command">npx --yes pkgxray@1.5.1 guard npm:ms@2.1.3</code>';
  const connection = '<code id="mcp-url">https://mcp.pkgxray.ca/mcp</code><button data-copy-target="mcp-url"></button>';
  const email = '<a class="__cf_email__">Protected email</a>';
  const check = (html, engine) => runSmoke(endpoint, {
    website, expectedEngine: 'rust-wasm', metadata: false,
    fetcher: async (url, options) => {
      if (url === website) return new Response(html);
      const response = await worker.fetch(new Request(url, options), env);
      if (new URL(url).pathname !== '/health') return response;
      return Response.json({ ...await response.json(), staticEngine: { name: engine } });
    },
  });
  assert.equal((await check(command + connection + email, 'rust-wasm')).passed, true);
  assert.equal((await check(command.replace('pkgxray@1.5.1', email) + connection, 'rust-wasm')).passed, false);
  const wrongEngine = await check(command + connection, 'javascript');
  assert.equal(wrongEngine.passed, false);
  assert.equal(wrongEngine.checks[0].name, 'health');
});
