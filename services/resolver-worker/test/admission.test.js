import assert from 'node:assert/strict';
import test from 'node:test';
import { readFile } from 'node:fs/promises';
import { canonicalRequest, signHmac } from '../src/protocol.js';

// Stub only platform imports; exercise the actual HTTP handler and protocol.
const source = (await readFile(new URL('../src/index.js', import.meta.url), 'utf8'))
  .replace('import { DurableObject } from "cloudflare:workers";', 'class DurableObject {}')
  .replace('import { Files } from "@cloudflare/sandbox";', 'class Files {}')
  .replace('"./protocol.js"', JSON.stringify(new URL('../src/protocol.js', import.meta.url).href));
const { default: worker } = await import(`data:text/javascript;base64,${Buffer.from(source).toString('base64')}`);
const token = 'admission-test-token-at-least-32-bytes';

async function request(valid = true) {
  const value = { requestId: crypto.randomUUID(), timestamp: Date.now(), contentLength: 1,
    artifactSha256: 'a'.repeat(64), scannerBuildId: 'b'.repeat(64),
    policySha256: 'c'.repeat(64), scenarioVersion: 'npm-install-v2' };
  return new Request('https://resolver.example/v1/resolve', { method: 'POST', body: 'x', headers: {
    'content-type': 'application/vnd.pkgxray.artifact+gzip', 'content-length': '1',
    'x-pkgxray-protocol': 'pkgxray-resolver-v1', 'x-pkgxray-request-id': value.requestId,
    'x-pkgxray-timestamp': String(value.timestamp), 'x-pkgxray-artifact-sha256': value.artifactSha256,
    'x-pkgxray-scanner-build': value.scannerBuildId, 'x-pkgxray-policy-sha256': value.policySha256,
    'x-pkgxray-scenario-version': value.scenarioVersion,
    'x-pkgxray-signature': valid ? await signHmac(token, canonicalRequest(value)) : '0'.repeat(64)
  } });
}

test('unauthenticated and rate-limited requests allocate no sandbox', async () => {
  let calls = 0;
  const env = { RESOLVER_AUTH_TOKEN: token,
    RESOLVER_SANDBOX: { getByName() { assert.fail('must not allocate sandbox'); } },
    RESOLVER_RATE_LIMITER: { async limit() { calls++; return { success: false }; } } };
  assert.equal((await worker.fetch(await request(false), env)).status, 401);
  assert.equal(calls, 0);
  const denied = await worker.fetch(await request(), env);
  assert.equal(denied.status, 429);
  assert.match(denied.headers.get('x-pkgxray-response-signature'), /^[a-f0-9]{64}$/);
  assert.equal(calls, 1);
});

test('missing admission binding fails closed before sandbox allocation', async () => {
  const env = { RESOLVER_AUTH_TOKEN: token,
    RESOLVER_SANDBOX: { getByName() { assert.fail('must not allocate sandbox'); } } };
  assert.equal((await worker.fetch(await request(), env)).status, 503);
});
