'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const sync = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const crypto = require('node:crypto');
const harnessRoot = path.resolve(__dirname, '..');
const rootSource = path.resolve(process.env.PKGXRAY_BIN_SOURCE_ROOT || harnessRoot);
const hash = bytes => crypto.createHash('sha256').update(bytes).digest('hex');
function sourceBuild(root) {
  const names = ['package.json', 'components/compose/package.json', 'components/compose/LICENSE'];
  for (const prefix of ['src', 'bin', 'components/compose/src', 'components/compose/bin']) {
    const walk = directory => { for (const item of sync.readdirSync(directory, { withFileTypes: true })) {
      const file = path.join(directory, item.name);
      if (item.isDirectory()) walk(file); else if (item.isFile()) names.push(path.relative(root, file).split(path.sep).join('/'));
    } }; walk(path.join(root, prefix));
  }
  const digest = crypto.createHash('sha256');
  for (const name of names.sort()) { const bytes = sync.readFileSync(path.join(root, name)); digest.update(`${name}\0${bytes.length}\0`); digest.update(bytes); }
  return digest.digest('hex');
}
const buildBefore = sourceBuild(rootSource);
if (process.env.PKGXRAY_BIN_EXPECTED_BUILD) assert.equal(buildBefore, process.env.PKGXRAY_BIN_EXPECTED_BUILD, 'Independent source identity before importing installer');
const { verifyInstalled } = require(path.join(rootSource, 'src/install.js'));
assert.equal(require(path.join(rootSource, 'src/artifact.js')).BUILD_ID, buildBefore);
const contractPath = path.join(harnessRoot, 'ci/npm-bin-link-contract-v1/supplement-v1.1.json');
assert.equal(hash(sync.readFileSync(contractPath)), sync.readFileSync(contractPath.replace('.json', '.sha256'), 'utf8').trim());
const contract = JSON.parse(sync.readFileSync(contractPath));
const scopePath = path.join(harnessRoot, 'ci/npm-bin-link-contract-v1/scope-components-v1.json');
assert.equal(hash(sync.readFileSync(scopePath)), sync.readFileSync(scopePath.replace('.json', '.sha256'), 'utf8').trim());
contract.cases.push(...JSON.parse(sync.readFileSync(scopePath)).cases);
async function snapshot(root) {
  const result = {};
  async function walk(rel = '') {
    for (const item of await fs.readdir(path.join(root, rel), { withFileTypes: true })) {
      const name = path.posix.join(rel, item.name), file = path.join(root, name);
      if (item.isSymbolicLink()) result[name] = ['link', await fs.readlink(file)];
      else if (item.isDirectory()) { result[name] = ['directory']; await walk(name); }
      else result[name] = ['file', hash(await fs.readFile(file))];
    }
  }
  await walk(); return result;
}
for (const c of contract.cases) test(c.id + ' exact declared executable identity', { skip: process.platform === 'win32' }, async t => {
  const root = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), 'pkgxray-bin-identity-unit-')));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  await fs.mkdir(path.join(root, 'node_modules'));
  const packages = [];
  for (const p of c.packages) {
    const files = { ...p.files, ...(c.omitManifestInventory ? {} : { 'package.json': JSON.stringify(p.manifest) + '\n' }) };
    const pkg = { location: p.location, name: p.manifest.name, entry: p.entry, files: new Map(Object.entries(files).map(([name, bytes]) => [name, hash(bytes)])), artifactSha256: hash('inert unit fixture identity:' + p.location) };
    packages.push(pkg);
    if (p.absent) continue;
    await fs.mkdir(path.join(root, p.location), { recursive: true });
    for (const [name, bytes] of Object.entries(files)) await fs.writeFile(path.join(root, p.location, name), bytes);
    if (c.alterManifestAfterInventory) await fs.writeFile(path.join(root, p.location, 'package.json'), JSON.stringify({ ...p.manifest, bin: { unrelated: 'other.js' } }));
    if (c.removeApprovedFileAfterInventory) await fs.rm(path.join(root, p.location, c.removeApprovedFileAfterInventory));
  }
  for (const [name, definition] of Object.entries(c.links)) {
    const file = path.join(root, name); await fs.mkdir(path.dirname(file), { recursive: true });
    if (definition.kind === 'file') await fs.writeFile(file, definition.bytes);
    else if (definition.kind === 'directory') await fs.mkdir(file);
    else { const target = path.join(root, typeof definition === 'string' ? definition : definition.target); await fs.symlink(definition.kind === 'absolute-link' ? target : path.relative(path.dirname(file), target), file); }
  }
  const before = await snapshot(root);
  let result, error;
  try { result = await verifyInstalled(root, packages, { requireCompleteTree: c.requireCompleteTree !== false }); }
  catch (e) { error = e; }
  assert.deepEqual(await snapshot(root), before, 'Verifier must be read-only');
  assert.equal(sourceBuild(rootSource), buildBefore);
  assert.equal(error ? 'threw' : 'returned', c.expected.outcome);
  if (error) {
    assert.equal(error.reason || null, c.expected.reason);
    if (c.expected.reason === 'INSTALL_TREE_INCOMPLETE') assert.equal(error.artifactDigest, packages[0].artifactSha256);
  } else if (c.expectedSkipped !== undefined) assert.equal(result.skipped.length, c.expectedSkipped);
});
