import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
const source = fileURLToPath(new URL('../', import.meta.url));
test('deployment preserves historical HTML and excludes repository state while protecting npm examples', async t => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'pkgxray-site-stage-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  const output = path.join(root, 'release');
  const historical = await fs.readFile(path.join(source, 'stats/index.html'), 'utf8');
  const stage = () => spawnSync(process.execPath, [path.join(source, 'prepare-deploy.mjs'), output], { encoding: 'utf8' });
  const first = stage(); assert.equal(first.status, 0, first.stderr);
  const emitted = await fs.readFile(path.join(output, 'stats/index.html'), 'utf8');
  assert.ok(emitted.includes('<body><!--email_off-->'));
  assert.equal(emitted.replaceAll('<!--email_off-->', '').replaceAll('<!--/email_off-->', ''), historical);
  assert.equal(await fs.readFile(path.join(source, 'stats/index.html'), 'utf8'), historical);
  for (const name of ['.git', '.wrangler', 'node_modules', '_site']) {
    await assert.rejects(fs.access(path.join(output, name)));
  }
  const second = stage(); assert.notEqual(second.status, 0);
  assert.equal(await fs.readFile(path.join(output, 'stats/index.html'), 'utf8'), emitted);
});
