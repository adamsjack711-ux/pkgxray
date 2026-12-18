import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('./', import.meta.url));
const options = process.argv.slice(2);
let staging;
try {
  if (options.length && (options.length !== 1 || options[0] !== '--dry-run')) {
    throw new Error('Usage: npm run deploy -- [--dry-run]');
  }
  const directory = process.env.PKGXRAY_HOSTED_WASM_DIR;
  if (!directory) throw new Error('Set PKGXRAY_HOSTED_WASM_DIR to the reviewed Rust bindings directory.');
  const pin = JSON.parse(await readFile(resolve(root, 'production-engine.json'), 'utf8'));
  staging = await mkdtemp(resolve(tmpdir(), 'pkgxray-reviewed-worker-'));
  for (const [file, expected] of Object.entries(pin.sha256)) {
    const bytes = await readFile(resolve(directory, file));
    const hash = createHash('sha256').update(bytes).digest('hex');
    if (hash !== expected) throw new Error(`${file} does not match the reviewed Rust build at ${pin.rustRevision}.`);
    await writeFile(resolve(staging, file), bytes, { flag: 'wx' });
  }
  const result = spawnSync(process.execPath, [
    resolve(root, 'node_modules/wrangler/bin/wrangler.js'),
    'versions', 'upload', '--config', 'wrangler.jsonc', '--keep-vars', ...options,
  ], { cwd: root, env: { ...process.env, PKGXRAY_HOSTED_WASM_DIR: staging }, stdio: 'inherit' });
  if (result.error) throw result.error;
  process.exitCode = result.status ?? 1;
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
} finally {
  if (staging) await rm(staging, { recursive: true, force: true });
}
