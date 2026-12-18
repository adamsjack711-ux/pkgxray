import fs from 'node:fs/promises';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = new URL('../../', import.meta.url);
const pkg = JSON.parse(await fs.readFile(new URL('package.json', root), 'utf8'));
const service = JSON.parse(await fs.readFile(new URL('package.json', import.meta.url), 'utf8'));
if (service.version !== pkg.version || !/^\d+\.\d+\.\d+$/.test(service.publishedCliVersion)) {
  throw new Error('Synchronize the service/scanner version and set a verified publishedCliVersion before building.');
}
await fs.mkdir(new URL('dist/', import.meta.url), { recursive: true });
const wasmDirectory = process.env.PKGXRAY_HOSTED_WASM_DIR;
let engine = null;
if (wasmDirectory) {
  const bindings = await fs.readFile(resolve(wasmDirectory, 'engine_wasm.js'));
  const wasm = await fs.readFile(resolve(wasmDirectory, 'engine_wasm_bg.wasm'));
  engine = { name: 'rust-wasm', sha256: createHash('sha256').update(wasm).digest('hex') };
  await fs.writeFile(new URL('dist/engine_wasm.mjs', import.meta.url), bindings);
  await fs.writeFile(new URL('dist/engine_wasm_bg.wasm', import.meta.url), wasm);
  await fs.writeFile(new URL('dist/auditor.mjs', import.meta.url),
    `import wasm from './engine_wasm_bg.wasm';
import { initSync, audit_evidence } from './engine_wasm.mjs';
initSync({ module: wasm });
export function auditEvidence(evidence) {
  return JSON.parse(audit_evidence(JSON.stringify(evidence), '{}'));
}
`);
} else {
  execFileSync(process.execPath, ['scripts/build-browser-extension.js', '--check'], { cwd: fileURLToPath(root), stdio: 'inherit' });
  const source = await fs.readFile(new URL('browser-extension/auditor.browser.js', root), 'utf8');
  // Reuse the verified pure browser engine and its vendored-parser license.
  await fs.writeFile(new URL('dist/auditor.mjs', import.meta.url),
    `const window = {};\nconst require = () => { throw new Error('Optional Node modules are unavailable in hosted analysis'); };\n${source}\nexport { auditEvidence };\n`);
}
// Scanner identity follows this build; the install suggestion follows the
// independently verified npm publication, which may still be an older release.
await fs.writeFile(new URL('dist/build-info.mjs', import.meta.url),
  `export const SCANNER_VERSION = ${JSON.stringify(pkg.version)};\nexport const PUBLISHED_CLI_VERSION = ${JSON.stringify(service.publishedCliVersion)};\nexport const STATIC_ENGINE = ${JSON.stringify(engine)};\n`);
