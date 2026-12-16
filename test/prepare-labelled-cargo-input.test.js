'use strict';
const test = require('node:test'), assert = require('node:assert/strict');
const fs = require('node:fs/promises'), path = require('node:path'), os = require('node:os'), crypto = require('node:crypto');
const { prepareLabelledCargoInput: prepare, validateListing, validateContract, reconcile, readStable, LIMITS } = require('../scripts/prepare-labelled-cargo-input');
const hash = bytes => crypto.createHash('sha256').update(bytes).digest('hex');
const posix = process.platform !== 'win32';
function ustar(entries) {
  const chunks = [];
  for (const e of entries) {
    const body = Buffer.isBuffer(e.body) ? e.body : Buffer.from(e.body || ''), header = Buffer.alloc(512);
    header.write(e.name, 0, 100); header.write((e.mode ?? 0o600).toString(8).padStart(7, '0') + '\0', 100); header.write('0000000\0', 108); header.write('0000000\0', 116);
    header.write((e.size ?? body.length).toString(8).padStart(11, '0') + '\0', 124); header.write('00000000000\0', 136); header.fill(32, 148, 156); header.write(e.type || '0', 156); if (e.link) header.write(e.link, 157, 100);
    header.write('ustar\0', 257); header.write('00', 263); header.write('inert', 265); header.write('inert', 297);
    const checksum = header.reduce((n, b) => n + b, 0); header.write(checksum.toString(8).padStart(6, '0') + '\0 ', 148);
    chunks.push(header, body, Buffer.alloc((512 - body.length % 512) % 512));
  }
  return require('node:zlib').gzipSync(Buffer.concat([...chunks, Buffer.alloc(1024)]));
}
const manifest = '[package]\nname="inert"\nversion="1.2.3"\n';
async function fixture(t, entries = [{ name: 'inert-1.2.3/Cargo.toml', body: manifest }, { name: 'inert-1.2.3/src/lib.rs', body: '\ufeffpub const INERT: bool = true;\n' }]) {
  const directory = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), 'pkgxray-prep-test-'))); await fs.chmod(directory, 0o700); t.after(() => fs.rm(directory, { recursive: true, force: true }));
  const archive = ustar(entries), archivePath = path.join(directory, 'opaque.bin'); await fs.writeFile(archivePath, archive, { mode: 0o600 });
  const freeze = { schemaVersion: 1, kind: 'frozen-cargo-source-evaluation-candidate', candidateRevision: 'a'.repeat(40), candidateBuildId: 'b'.repeat(64), selectionReceiptSha256: 'c'.repeat(64), cases: [{ archivePath, archiveSha256: hash(archive), sourceBodiesOpened: false, labelsPending: true }], sourceExtractionAuthorizedByThisFreeze: false };
  const candidateFreezePath = path.join(directory, 'freeze.json'), freezeBytes = Buffer.from(JSON.stringify(freeze)); await fs.writeFile(candidateFreezePath, freezeBytes, { mode: 0o600 });
  const contract = { schemaVersion: 1, kind: 'approved-source-preparation-only', archivePath, archiveSha256: hash(archive), name: 'inert', version: '1.2.3', outputPath: path.join(directory, 'payload.json'), workspaceParent: directory, selectionReceiptSha256: 'c'.repeat(64), candidateFreezeSha256: hash(freezeBytes) };
  const contractPath = path.join(directory, 'contract.json');
  async function options() { const bytes = Buffer.from(JSON.stringify(contract)); await fs.writeFile(contractPath, bytes, { mode: 0o600 }); return { contractPath, contractSha256: hash(bytes), candidateFreezePath, candidateFreezeSha256: hash(freezeBytes) }; }
  return { directory, archive, contract, options, archivePath };
}
const line = (name, type = '-', bytes = 1) => `${type}rw-r--r-- inert/inert ${bytes} 2020-01-01 00:00 ${name}`;
test('pure listing guards reject links, duplicate/case aliases, ancestor files, traversal and wrong roots', () => {
  const base = line('inert-1.2.3/Cargo.toml');
  for (const extra of [line('inert-1.2.3/link -> outside', 'l'), line('inert-1.2.3/Cargo.toml'), line('inert-1.2.3/cargo.toml'), line('inert-1.2.3/src') + '\n' + line('inert-1.2.3/src/a.rs'), line('inert-1.2.3/../out'), line('other-1.2.3/a.rs'), line('inert-1.2.3/SRC/a.rs') + '\n' + line('inert-1.2.3/src/b.rs')]) assert.throws(() => validateListing(base + '\n' + extra, 'inert', '1.2.3'));
  assert.throws(() => validateListing(line('inert-1.2.3/no.toml'), 'inert', '1.2.3'));
  assert.throws(() => validateListing(base + '\n' + line('inert-1.2.3/big.rs', '-', LIMITS.expandedBytes), 'inert', '1.2.3'));
  assert.throws(() => validateListing('x'.repeat(LIMITS.listingBytes + 1), 'inert', '1.2.3'));
  assert.equal(validateListing(base + '\n' + line('inert-1.2.3/src/a.rs'), 'inert', '1.2.3').length, 3);
});
test('schema rejects callback/config injection and invalid whole-file pins', () => {
  assert.throws(() => validateContract({}));
  const c = { schemaVersion: 1, kind: 'approved-source-preparation-only', archivePath: path.resolve('inert-archive'), archiveSha256: 'a'.repeat(64), name: 'inert', version: '1.2.3', outputPath: path.resolve('inert-output'), workspaceParent: path.resolve('inert-private'), selectionReceiptSha256: 'b'.repeat(64), candidateFreezeSha256: 'c'.repeat(64) };
  assert.equal(validateContract(c), c);
  for (const extra of [{ command: '/tmp/target' }, { expectedWholeFilePins: [{ relativePath: '../out', sha256: 'a'.repeat(64) }] }, { name: '../x' }]) assert.throws(() => validateContract({ ...c, ...extra }));
});
test('inert guarded preparation preserves BOM and original raw hashes, omits unknown content and keeps stdout source-free', { skip: !posix }, async t => {
  const f = await fixture(t, [{ name: 'inert-1.2.3/Cargo.toml', body: '\ufeff' + manifest }, { name: 'inert-1.2.3/src/lib.rs', body: '\ufeffconst PRIVATE_MARKER: bool = true;\n' }, { name: 'inert-1.2.3/.env', body: 'INERT_SECRET' }, { name: 'inert-1.2.3/native.so', body: 'native' }, { name: 'inert-1.2.3/binary.rs', body: Buffer.from([0, 1]) }, { name: 'inert-1.2.3/invalid.rs', body: Buffer.from([255]) }]);
  const result = await prepare(await f.options()), payload = JSON.parse(await fs.readFile(f.contract.outputPath, 'utf8'));
  assert.equal(result.prepared, true); assert.equal(result.files, 2); assert.equal(result.labelsPending, true); assert.equal(result.analysisPerformed, false);
  assert.equal(payload.provenance.manifestIdentity, 'unresolved'); assert.equal(payload.sources[0].text[0], '\ufeff');
  for (const item of payload.sources) { assert.equal(hash(Buffer.from(item.text)), item.rawSha256); assert.equal(Buffer.byteLength(item.text), item.bytes); assert.equal(item.utf8BomPresent, true); }
  assert.deepEqual(payload.omissions.map(x => x.status).sort(), ['binary', 'invalid-utf8', 'native', 'sensitive-path']);
  assert.equal(JSON.stringify(result).includes('PRIVATE_MARKER'), false); assert.equal(JSON.stringify(result).includes('lib.rs'), false);
  assert.equal((await fs.stat(f.contract.outputPath)).mode & 0o777, 0o600); assert.deepEqual(await fs.readFile(f.archivePath), f.archive);
  assert.equal((await fs.readdir(f.directory)).some(n => n.startsWith('pkgxray-cargo-artifact-')), false);
});
test('whole-file pin must match selected raw bytes; absence, omission or mismatch releases no payload', { skip: !posix }, async t => {
  for (const relativePath of ['src/lib.rs', 'missing.rs', 'native.so']) {
    const f = await fixture(t); f.contract.expectedWholeFilePins = [{ relativePath, sha256: '0'.repeat(64) }];
    await assert.rejects(prepare(await f.options())); await assert.rejects(fs.lstat(f.contract.outputPath), { code: 'ENOENT' });
    assert.equal((await fs.readdir(f.directory)).some(n => n.startsWith('pkgxray-cargo-artifact-')), false);
  }
  const f = await fixture(t); f.contract.expectedWholeFilePins = [{ relativePath: 'src/lib.rs', sha256: hash(Buffer.from('\ufeffpub const INERT: bool = true;\n')) }]; assert.equal((await prepare(await f.options())).prepared, true);
});
test('archive hash mismatch, unsafe file mode/hardlinks and output exclusivity preserve existing inputs', { skip: !posix }, async t => {
  const f = await fixture(t); await fs.appendFile(f.archivePath, 'x'); await assert.rejects(prepare(await f.options()), error => error.code === 'PREP_ARCHIVE_HASH');
  const g = await fixture(t); await fs.writeFile(g.contract.outputPath, 'existing', { mode: 0o600 }); await assert.rejects(prepare(await g.options())); assert.equal(await fs.readFile(g.contract.outputPath, 'utf8'), 'existing');
  const h = await fixture(t); await fs.link(h.archivePath, path.join(h.directory, 'alias')); await assert.rejects(prepare(await h.options()));
  const j = await fixture(t); await fs.chmod(j.archivePath, 0o644); await assert.rejects(prepare(await j.options()));
});
test('native archive links/duplicates and oversized selected text cannot become prepared original source', { skip: !posix }, async t => {
  for (const extra of [{ name: 'inert-1.2.3/link', type: '2', link: 'Cargo.toml' }, { name: 'inert-1.2.3/Cargo.toml', body: manifest }]) {
    const f = await fixture(t, [{ name: 'inert-1.2.3/Cargo.toml', body: manifest }, extra]); await assert.rejects(prepare(await f.options())); await assert.rejects(fs.lstat(f.contract.outputPath), { code: 'ENOENT' });
  }
  const f = await fixture(t, [{ name: 'inert-1.2.3/Cargo.toml', body: manifest }, { name: 'inert-1.2.3/large.rs', body: 'x'.repeat(LIMITS.fileBytes + 1) }]);
  await prepare(await f.options()); const p = JSON.parse(await fs.readFile(f.contract.outputPath)); assert.equal(p.sources.length, 1); assert.equal(p.omissions[0].status, 'file-byte-budget');
});
test('materialized inventory mismatch and expired stable read fail closed without content errors', { skip: !posix }, async t => {
  const f = await fixture(t); await assert.rejects(reconcile(f.directory, [], Date.now() + 1000), error => error.code === 'PREP_INVENTORY_MISMATCH');
  await assert.rejects(readStable(f.archivePath, LIMITS.archiveBytes, Date.now() - 1), error => error.code === 'PREP_DEADLINE');
  const alias = path.join(f.directory, 'link'); await fs.symlink(f.archivePath, alias); await assert.rejects(readStable(alias, LIMITS.archiveBytes, Date.now() + 1000));
});
test('outer absolute watchdog kills only its own detached child group including trusted inert descendant', { skip: !posix }, async t => {
  const f = await fixture(t), driver = path.join(f.directory, 'trusted-timeout.cjs'), heartbeat = path.join(f.directory, 'heartbeat');
  const grandchild = `const fs=require('node:fs');process.on('SIGTERM',()=>{});setInterval(()=>fs.appendFileSync(${JSON.stringify(heartbeat)},'x'),10);`;
  await fs.writeFile(driver, `const {spawn}=require('node:child_process');process.on('SIGTERM',()=>{});spawn(process.execPath,['-e',${JSON.stringify(grandchild)}],{stdio:'inherit'});setInterval(()=>{},1000);`, { mode: 0o600 });
  const { runChild } = require('../scripts/prepare-labelled-cargo-input'), start = Date.now();
  await assert.rejects(runChild([driver], { PATH: '/usr/bin:/bin' }, Date.now() + 350), error => error.code === 'PREP_DEADLINE');
  assert.ok(Date.now() - start < 3000);
  const before = await fs.readFile(heartbeat, 'utf8'); await new Promise(resolve => setTimeout(resolve, 80)); assert.equal(await fs.readFile(heartbeat, 'utf8'), before); assert.ok(before.length > 0);
});
test('source file-count budget remains explicit; frozen selection and CLI failures do not expose source or paths', { skip: !posix }, async t => {
  const entries = [{ name: 'inert-1.2.3/Cargo.toml', body: manifest }, ...Array.from({ length: 201 }, (_, i) => ({ name: `inert-1.2.3/src/unit${String(i).padStart(3, '0')}.rs`, body: 'fn inert(){}\n' }))];
  const f = await fixture(t, entries); const result = await prepare(await f.options()); assert.equal(result.files, 200); const payload = JSON.parse(await fs.readFile(f.contract.outputPath)); assert.equal(payload.omissions.filter(x => x.status === 'aggregate-budget').length, 2);
  const g = await fixture(t); const options = await g.options(); options.candidateFreezeSha256 = '0'.repeat(64); await assert.rejects(prepare(options), error => error.code === 'PREP_CONTRACT_PIN' && !error.message.includes(g.directory));
  const execFile = require('node:util').promisify(require('node:child_process').execFile);
  await assert.rejects(execFile(process.execPath, [require.resolve('../scripts/prepare-labelled-cargo-input'), '--invalid', g.directory]), error => { assert.equal(error.stdout, ''); assert.equal(error.stderr, 'PREP_ARGUMENTS\n'); return true; });
});
test('aggregate attempted-byte ceiling and sensitive whole-file pins preserve unknowns without release', { skip: !posix }, async t => {
  const entries = [{ name: 'inert-1.2.3/Cargo.toml', body: manifest }, ...Array.from({ length: 33 }, (_, i) => ({ name: `inert-1.2.3/src/file${String(i).padStart(2, '0')}.rs`, body: ' '.repeat(LIMITS.fileBytes) }))];
  const f = await fixture(t, entries); const result = await prepare(await f.options()); assert.ok(result.sourceBytes <= LIMITS.sourceBytes); assert.equal(result.files, 32); const p = JSON.parse(await fs.readFile(f.contract.outputPath)); assert.equal(p.omissions.filter(x => x.status === 'aggregate-budget').length, 2);
  const g = await fixture(t, [{ name: 'inert-1.2.3/Cargo.toml', body: manifest }, { name: 'inert-1.2.3/.env', body: 'inert' }]); g.contract.expectedWholeFilePins = [{ relativePath: '.env', sha256: hash(Buffer.from('inert')) }]; await assert.rejects(prepare(await g.options()), error => error.code === 'PREP_WHOLE_FILE_PIN'); await assert.rejects(fs.lstat(g.contract.outputPath), { code: 'ENOENT' });
});
test('listing entry ceiling and exact materialized types/sizes are enforced', { skip: !posix }, async t => {
  assert.throws(() => validateListing(Array.from({ length: LIMITS.entries + 1 }, (_, i) => line(`inert-1.2.3/${i === 0 ? 'Cargo.toml' : i + '.rs'}`)).join('\n'), 'inert', '1.2.3'));
  const f = await fixture(t), materialized = path.join(f.directory, 'materialized'); await fs.mkdir(materialized); await fs.writeFile(path.join(materialized, 'Cargo.toml'), manifest);
  const expected = [{ relativePath: 'Cargo.toml', type: 'file', bytes: Buffer.byteLength(manifest) }]; await reconcile(materialized, expected, Date.now() + 1000);
  for (const entry of [{ ...expected[0], bytes: 1 }, { ...expected[0], type: 'directory' }]) await assert.rejects(reconcile(materialized, [entry], Date.now() + 1000), error => error.code === 'PREP_INVENTORY_MISMATCH');
  await fs.writeFile(path.join(materialized, 'unexpected'), 'inert'); await assert.rejects(reconcile(materialized, expected, Date.now() + 1000), error => error.code === 'PREP_INVENTORY_MISMATCH');
});
test('read-only archive directory modes are readable after normalization and scratch cleanup remains complete', { skip: !posix }, async t => {
  const f = await fixture(t, [{ name: 'inert-1.2.3/Cargo.toml', body: manifest }, { name: 'inert-1.2.3/protected/', type: '5', mode: 0 }, { name: 'inert-1.2.3/protected/lib.rs', body: 'fn inert(){}', mode: 0 }]);
  assert.equal((await prepare(await f.options())).files, 2); assert.equal((await fs.readdir(f.directory)).some(n => n.startsWith('pkgxray-cargo-artifact-')), false);
});
test('worker result is an exact bounded scalar schema; poisoned body/path fields never reach stdout', async t => {
  const { validateChildResult, runChild } = require('../scripts/prepare-labelled-cargo-input');
  const good = { prepared: true, files: 1, sourceBytes: 12, omittedFiles: 0, inventoryEntries: 1, manifestIdentityResolved: true };
  assert.deepEqual(validateChildResult(good), good);
  for (const poisoned of [{ ...good, source: 'PRIVATE_SOURCE' }, { ...good, files: 'PRIVATE_PATH' }, { ...good, sourceBytes: LIMITS.sourceBytes + 1 }, { ...good, inventoryEntries: null }]) assert.throws(() => validateChildResult(poisoned), error => error.code === 'PREP_CHILD_RESULT');
  if (!posix) return;
  const f = await fixture(t), driver = path.join(f.directory, 'trusted-poison.cjs'); await fs.writeFile(driver, `process.stdout.write(${JSON.stringify(JSON.stringify({ ...good, sourcePath: '/PRIVATE_PATH', text: 'PRIVATE_SOURCE' }))});`, { mode: 0o600 });
  await assert.rejects(runChild([driver], { PATH: '/usr/bin:/bin' }, Date.now() + 2000), error => !error.message.includes('PRIVATE'));
});
test('direct internal CLI without trusted preload and pinned metadata rejects before touching archive', { skip: !posix }, async t => {
  const f = await fixture(t), jobPath = path.join(f.directory, 'job.json'); await fs.writeFile(jobPath, JSON.stringify({ contract: f.contract, deadline: Number.MAX_SAFE_INTEGER, workspace: f.directory }), { mode: 0o600 });
  const before = await fs.readdir(f.directory), execFile = require('node:util').promisify(require('node:child_process').execFile);
  await assert.rejects(execFile(process.execPath, [require.resolve('../scripts/prepare-labelled-cargo-input'), '--child', jobPath]), error => { assert.equal(error.stdout, ''); assert.equal(error.stderr, 'PREP_INTERNAL_CHILD\n'); return true; });
  assert.deepEqual(await fs.readdir(f.directory), before); assert.deepEqual(await fs.readFile(f.archivePath), f.archive);
});
