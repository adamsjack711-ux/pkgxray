'use strict';
const test = require('node:test'), assert = require('node:assert/strict');
const fs = require('node:fs/promises'), path = require('node:path'), os = require('node:os'), crypto = require('node:crypto');
const { allowFixtureArchiveCommand, guardSource } = require('../scripts/packed-cargo-library-smoke');
async function fixture(t, profile) {
  const root = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), 'pkgxray-packed-tar-')));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  const workspace = path.join(root, profile === 'actions' ? 'pkgxray-action-artifact-fixture' : 'pkgxray-cargo-artifact-fixture'), destination = path.join(workspace, 'source');
  await fs.mkdir(workspace, { mode: 0o700 }); await fs.mkdir(destination, { mode: 0o700 });
  const archive = path.join(workspace, profile === 'actions' ? 'archive.tar.gz' : 'artifact.crate'), bytes = Buffer.from('inert bounded fixture bytes');
  await fs.writeFile(archive, bytes, { mode: 0o600 });
  return { root, workspace, archive, destination,
    config: { ...(profile ? { profile } : {}), tempRoot: root, archiveBytes: bytes.length, archiveSha256: crypto.createHash('sha256').update(bytes).digest('hex'), tarLogPath: path.join(root, 'tar.log'), deniedPath: path.join(root, 'denied') },
    options: { env: { PATH: '/usr/bin:/bin', LANG: 'C', LC_ALL: 'C' }, stdio: ['ignore', 'pipe', 'pipe'] },
    extraction: ['-xzf', archive, '-C', destination, '--strip-components', '1', '--no-same-owner', '--no-same-permissions'] };
}
test('packed Cargo guard permits only a bound listing, extraction and permission normalization', async t => {
  const f = await fixture(t), state = {};
  assert.equal(allowFixtureArchiveCommand('/usr/bin/tar', f.extraction, f.options, f.config, state), false);
  assert.equal(allowFixtureArchiveCommand('/usr/bin/tar', ['-tvzf', f.archive], f.options, f.config, state), 'list');
  assert.equal(allowFixtureArchiveCommand('/usr/bin/tar', ['-tvzf', f.archive], f.options, f.config, state), false);
  assert.equal(allowFixtureArchiveCommand('/usr/bin/tar', f.extraction, f.options, f.config, state), 'extract');
  assert.equal(allowFixtureArchiveCommand('/usr/bin/tar', f.extraction, f.options, f.config, state), false);
  const permissions = ['-R', 'u+rX', f.destination];
  assert.equal(allowFixtureArchiveCommand('/bin/chmod', ['-R', '777', f.destination], f.options, f.config, state), false);
  assert.equal(allowFixtureArchiveCommand('/bin/chmod', ['-R', 'u+rX', f.root], f.options, f.config, state), false);
  assert.equal(allowFixtureArchiveCommand('/bin/chmod', permissions, f.options, f.config, state), 'permissions');
  assert.equal(allowFixtureArchiveCommand('/bin/chmod', permissions, f.options, f.config, state), false);
  assert.doesNotThrow(() => new (require('node:vm').Script)(guardSource(f.config)));
});
test('packed Cargo guard rejects executable, shell, environment, hash and path substitutions', async t => {
  const f = await fixture(t), listing = ['-tvzf', f.archive];
  for (const command of ['tar', '/bin/sh', process.execPath]) assert.equal(allowFixtureArchiveCommand(command, listing, f.options, f.config, {}), false);
  for (const options of [{ ...f.options, shell: true }, { ...f.options, detached: true }, { ...f.options, env: { ...f.options.env, TAR_OPTIONS: '--checkpoint-action=exec=inert' } }]) assert.equal(allowFixtureArchiveCommand('/usr/bin/tar', listing, options, f.config, {}), false);
  for (const config of [{ ...f.config, archiveSha256: '0'.repeat(64) }, { ...f.config, archiveBytes: f.config.archiveBytes + 1 }, { ...f.config, tempRoot: path.dirname(f.root) }]) assert.equal(allowFixtureArchiveCommand('/usr/bin/tar', listing, f.options, config, {}), false);
  assert.equal(allowFixtureArchiveCommand('/bin/chmod', ['-R', 'u+rX', f.destination], f.options, f.config, {}), false);
  const state = {}; assert.equal(allowFixtureArchiveCommand('/usr/bin/tar', listing, f.options, f.config, state), 'list');
  const changed = [...f.extraction]; changed[3] = f.root;
  assert.equal(allowFixtureArchiveCommand('/usr/bin/tar', changed, f.options, f.config, state), false);
  await fs.writeFile(f.archive, 'changed inert bytes');
  assert.equal(allowFixtureArchiveCommand('/usr/bin/tar', listing, f.options, f.config, {}), false);
});
test('only an explicit fixed Actions fixture profile admits its own archive sequence', async t => {
  const f = await fixture(t, 'actions'), state = {}, listing = ['-tvzf', f.archive];
  const { profile, ...cargoDefault } = f.config;
  assert.equal(allowFixtureArchiveCommand('/usr/bin/tar', listing, f.options, cargoDefault, {}), false);
  assert.equal(allowFixtureArchiveCommand('/usr/bin/tar', listing, f.options, { ...f.config, profile: 'arbitrary' }, {}), false);
  assert.equal(allowFixtureArchiveCommand('/usr/bin/tar', listing, f.options, f.config, state), 'list');
  assert.equal(allowFixtureArchiveCommand('/usr/bin/tar', f.extraction, f.options, f.config, state), 'extract');
  assert.equal(allowFixtureArchiveCommand('/bin/chmod', ['-R', 'u+rX', f.destination], f.options, f.config, state), 'permissions');
  assert.equal(allowFixtureArchiveCommand('/usr/bin/tar', listing, f.options, f.config, state), false);
});
