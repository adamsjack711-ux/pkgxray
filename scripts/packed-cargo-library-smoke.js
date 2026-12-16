'use strict';

// Trusted test harness only; this file is not shipped as scanner runtime.
function failure(code) { const error = new Error(code); error.code = code; return error; }
function allowFixtureArchiveCommand(command, args, options, config, state) {
  const fs = require('node:fs'), path = require('node:path'), crypto = require('node:crypto');
  try {
    if (!['/usr/bin/tar', '/bin/chmod'].includes(command) || !Array.isArray(args) || options?.shell || options?.detached) return false;
    const env = options?.env || {};
    if (Object.keys(env).sort().join(',') !== 'LANG,LC_ALL,PATH' || env.PATH !== '/usr/bin:/bin' || env.LANG !== 'C' || env.LC_ALL !== 'C') return false;
    const archive = command === '/bin/chmod' ? state.listed : args[1], workspace = typeof archive === 'string' ? path.dirname(archive) : '';
    if (config.profile !== undefined && config.profile !== 'actions') return false;
    const actions = config.profile === 'actions';
    if (config.listingOnly !== undefined && (config.listingOnly !== true || actions)) return false;
    if (config.listingOnly === true && command !== '/usr/bin/tar') return false;
    const workspacePattern = actions ? /^pkgxray-action-artifact-[A-Za-z0-9]+$/ : /^pkgxray-cargo-artifact-[A-Za-z0-9]+$/;
    if (!path.isAbsolute(workspace) || path.dirname(workspace) !== config.tempRoot || !workspacePattern.test(path.basename(workspace)) || path.basename(archive) !== (actions ? 'archive.tar.gz' : 'artifact.crate')) return false;
    const directory = fs.lstatSync(workspace), file = fs.lstatSync(archive);
    if (!directory.isDirectory() || (directory.mode & 0o777) !== 0o700 || fs.realpathSync(workspace) !== workspace || !file.isFile() || file.nlink !== 1 || file.size !== config.archiveBytes || fs.realpathSync(archive) !== archive) return false;
    if (crypto.createHash('sha256').update(fs.readFileSync(archive)).digest('hex') !== config.archiveSha256) return false;
    const destination = path.join(workspace, 'source');
    if (command === '/bin/chmod') {
      if (!state.extracted || state.permissions || JSON.stringify(args) !== JSON.stringify(['-R', 'u+rX', destination])) return false;
      const target = fs.lstatSync(destination);
      if (!target.isDirectory() || fs.realpathSync(destination) !== destination) return false;
      state.permissions = true; return 'permissions';
    }
    if (args.length === 2 && args[0] === '-tvzf' && !state.listed) { state.listed = archive; return 'list'; }
    if (config.listingOnly === true) return false;
    if (state.listed !== archive || state.extracted || JSON.stringify(args) !== JSON.stringify(['-xzf', archive, '-C', destination, '--strip-components', '1', '--no-same-owner', '--no-same-permissions'])) return false;
    const target = fs.lstatSync(destination);
    if (!target.isDirectory() || fs.realpathSync(destination) !== destination || (target.mode & 0o777) !== 0o700) return false;
    state.extracted = true; return 'extract';
  } catch { return false; }
}

function guardSource(config) {
  return `const config=${JSON.stringify(config)};const fs=require('node:fs');const deny=()=>{fs.appendFileSync(config.deniedPath,'denied\\n');throw new Error('packed-cargo-operation-denied')};
for(const [name,keys] of [['node:http',['request','get']],['node:https',['request','get']],['node:net',['connect','createConnection']],['node:tls',['connect']],['node:dns',['lookup','resolve','resolve4','resolve6']]])for(const key of keys)require(name)[key]=deny;
globalThis.fetch=deny;require('node:net').Socket.prototype.connect=deny;for(const key of ['lookup','resolve','resolve4','resolve6'])require('node:dns').promises[key]=deny;
const child=require('node:child_process'),spawn=child.spawn,state={},allow=${allowFixtureArchiveCommand.toString()};for(const key of ['spawnSync','exec','execSync','execFile','execFileSync','fork'])child[key]=deny;
child.spawn=(file,args,options)=>{const kind=allow(file,args,options,config,state);if(!kind)return deny();fs.appendFileSync(config.tarLogPath,kind+'\\n');return spawn(file,args,options)};
`;
}

async function runCargoLibraryCases({ candidate, temp, command, deniedPath }) {
  const fs = require('node:fs/promises'), path = require('node:path');
  const cases = [
    { id: 'cargo-artifact-custom-text', target: 'tools/custom.payload', source: 'fn main() {}\n' },
    { id: 'cargo-artifact-native-python-suffix', target: 'tools/native.py', source: 'import base64\nexec(base64.b64decode("aW5lcnQ="))\n' }
  ];
  const rows = [];
  for (const fixture of cases) {
    const directory = path.join(temp, fixture.id), cleanups = [];
    await fs.mkdir(directory, { mode: 0o700 });
    const archive = path.join(directory, 'inert.crate'), dependencyFile = path.join(directory, 'dependency.json');
    let dependency, archiveBytes;
    try {
      const built = await require('../test/helpers/cargo-fixture').crate({ after: fn => cleanups.push(fn) }, {
        files: { 'Cargo.toml': `[package]\nname="sample"\nversion="1.2.3"\nbuild="${fixture.target}"\n`, [fixture.target]: fixture.source }
      });
      dependency = built.dep; archiveBytes = built.bytes.length;
      await fs.writeFile(archive, built.bytes, { flag: 'wx', mode: 0o600 });
      await fs.writeFile(dependencyFile, JSON.stringify(dependency), { flag: 'wx', mode: 0o600 });
    } finally { await Promise.all(cleanups.map(fn => fn())); }
    const project = path.join(directory, 'project'); await fs.mkdir(project, { mode: 0o700 });
    await fs.writeFile(path.join(project, 'Cargo.lock'), `version=3\n[[package]]\nname="sample"\nversion="1.2.3"\nsource="registry+https://github.com/rust-lang/crates.io-index"\nchecksum="${dependency.checksum}"\n`, { flag: 'wx', mode: 0o600 });
    const tarLogPath = path.join(directory, 'trusted-tar.log'), guard = path.join(directory, 'boundary.cjs');
    await fs.writeFile(tarLogPath, '', { flag: 'wx', mode: 0o600 });
    await fs.writeFile(guard, guardSource({ tempRoot: temp, archiveBytes, archiveSha256: dependency.checksum, tarLogPath, deniedPath }), { flag: 'wx', mode: 0o600 });
    const result = await command(process.execPath, ['--require', guard, __filename, candidate, project, archive, dependencyFile, fixture.target], { cwd: temp });
    if (result.code !== 0) {
      let code; try { code = JSON.parse(result.stderr).error; } catch {}
      throw failure(/^cargo-library-[a-z-]{1,60}$/.test(code || '') ? code : 'cargo-library-child');
    }
    let parsed; try { parsed = JSON.parse(result.stdout); } catch { throw failure('cargo-library-json'); }
    if (parsed.passed !== true || await fs.readFile(tarLogPath, 'utf8') !== 'list\nextract\npermissions\n') throw failure('cargo-library-tool-log');
    rows.push({ id: fixture.id, ...parsed, trustedTarCommands: 2, trustedPermissionCommands: 1 });
  }
  return rows;
}

async function runCargoNamespaceCase({ candidate, temp, command, deniedPath }) {
  const fs = require('node:fs/promises'), path = require('node:path');
  const fixture = require('../test/helpers/cargo-namespace-fixture').cargoNamespaceFixture();
  const directory = path.join(temp, 'cargo-materialized-namespace-case');
  await fs.mkdir(directory, { mode: 0o700 });
  const archive = path.join(directory, 'inert.crate'), dependencyFile = path.join(directory, 'dependency.json');
  await fs.writeFile(archive, fixture.bytes, { flag: 'wx', mode: 0o600 });
  await fs.writeFile(dependencyFile, JSON.stringify(fixture.dependency), { flag: 'wx', mode: 0o600 });
  const project = path.join(directory, 'project'); await fs.mkdir(project, { mode: 0o700 });
  await fs.writeFile(path.join(project, 'Cargo.lock'), `version=3\n[[package]]\nname="sample"\nversion="1.2.3"\nsource="registry+https://github.com/rust-lang/crates.io-index"\nchecksum="${fixture.dependency.checksum}"\n`, { flag: 'wx', mode: 0o600 });
  const tarLogPath = path.join(directory, 'trusted-tar.log'), guard = path.join(directory, 'boundary.cjs');
  await fs.writeFile(tarLogPath, '', { flag: 'wx', mode: 0o600 });
  await fs.writeFile(guard, guardSource({ tempRoot: temp, archiveBytes: fixture.bytes.length, archiveSha256: fixture.dependency.checksum,
    tarLogPath, deniedPath, listingOnly: true }), { flag: 'wx', mode: 0o600 });
  const childEnv = { PATH: path.dirname(process.execPath) + ':/usr/bin:/bin', HOME: temp, TMPDIR: temp,
    XDG_CONFIG_HOME: temp, XDG_CACHE_HOME: temp, PKGXRAY_SURFACE_SCANS: '1', PKGXRAY_JEV_REVIEW: '0' };
  const run = await command(process.execPath, ['--require', guard, __filename, candidate, project, archive, dependencyFile, '', 'namespace-limit'], { cwd: temp, env: childEnv });
  if (run.code !== 0) throw failure('cargo-library-namespace-child');
  let result; try { result = JSON.parse(run.stdout); } catch { throw failure('cargo-library-namespace-json'); }
  if (result.passed !== true || result.sourceCaptured !== false || result.namespaceRejectedBeforeExtraction !== true ||
      result.installationApproval !== false || await fs.readFile(tarLogPath, 'utf8') !== 'list\n') throw failure('cargo-library-namespace-result');
  return { id: 'cargo-materialized-namespace-limit', ...result, trustedTarCommands: 1, trustedListingCommands: 1,
    trustedExtractionCommands: 0, trustedPermissionCommands: 0 };
}

async function namespaceChild(candidate, project, archive, dependency) {
  const assert = require('node:assert/strict'), fs = require('node:fs/promises'), path = require('node:path');
  const { scanLocalSurface, publicSurfaceResult } = require(path.join(candidate, 'src/surface-scans'));
  const { authorizationFor } = require(path.join(candidate, 'src/approval-policy'));
  const { marker, maxEntries, explicitEntries, materializedEntries } = require('../test/helpers/cargo-namespace-fixture').cargoNamespaceFixture();
  assert.equal('TYPESAFE_API_KEY' in process.env, false); assert.equal('PKGXRAY_JEV_KEY_FILE' in process.env, false);
  const originalLock = await fs.readFile(path.join(project, 'Cargo.lock'), 'utf8');
  let modelRequests = 0, downloads = 0;
  const result = await scanLocalSurface('rust-go', project, { verifyArtifacts: true, vulnerabilityCheck: false,
    jevReview: 'preview', jevOptions: { apiKey: '', request: () => { modelRequests++; throw Error('unexpected-model-request'); } },
    artifactOptions: { maxEntries, downloadFile: async (url, destination, options) => {
      downloads++;
      if (String(url) !== `https://crates.io/api/v1/crates/${dependency.name}/${dependency.version}/download` || options.maxBytes < (await fs.stat(archive)).size) throw failure('cargo-library-namespace-download');
      options.validate(url); await fs.copyFile(archive, destination, require('node:fs').constants.COPYFILE_EXCL);
    } }
  });
  const artifact = result.artifacts?.[0];
  assert.equal(artifact?.checksumStatus, 'verified'); assert.equal(artifact.sha256, dependency.checksum);
  assert.equal(artifact.status, 'review'); assert.equal(artifact.sourceStatus, 'not-inspected');
  assert.equal(artifact.reason, 'Crate archive materialized namespace exceeds the entry limit');
  assert.equal(artifact.identityStatus, undefined);
  assert.equal(result.artifactCoverage.complete, false); assert.equal(result.artifactCoverage.verified, 1);
  assert.equal(result.artifactCoverage.sourceFiles, 0); assert.equal(result.artifactCoverage.limits.maxEntries, maxEntries);
  assert.equal(result.artifactCoverage.limits.maxPathDepth, 32);
  assert.deepEqual(Object.keys(result.sourceFiles), ['Cargo.lock']); assert.equal(result.sourceFiles['Cargo.lock'], originalLock);
  assert.equal(JSON.stringify(result).includes(marker), false);
  assert.equal(result.report.verdict, 'review'); assert.equal(result.allowed, false); assert.equal(result.installationApproval, false);
  assert.equal(result.assessment.installationAuthorized, false);
  assert.deepEqual(result.assessment.authorization, authorizationFor(result.report, { sourceCoverage: result.sourceCoverage }));
  assert.equal(result.assessment.authorization.explicitOverride, false);
  assert.ok(result.assessment.authorization.mandatoryHoldReasons.includes('incomplete-source-scan'));
  assert.ok(result.assessment.authorization.mandatoryHoldReasons.includes('incomplete-dependency-scan'));
  assert.equal(result.jevReview.status, 'preview');
  assert.ok(result.jevReview.request.state.excerpts.length > 0);
  for (const excerpt of result.jevReview.request.state.excerpts) assert.equal(excerpt.text, result.sourceFiles[excerpt.file]);
  assert.equal(JSON.stringify(publicSurfaceResult(result)).includes(marker), false);
  assert.equal(modelRequests, 0); assert.equal(downloads, 1);
  process.stdout.write(JSON.stringify({ passed: true, verdict: 'review', checksumVerified: true, identityMatched: false,
    explicitArchiveEntries: explicitEntries, configuredMaxEntries: maxEntries, materializedNamespaceEntries: materializedEntries,
    namespaceRejectedBeforeExtraction: true, sourceCaptured: false, returnedArtifactSourceFiles: 0, sourceCoverageComplete: false,
    originalLocalLockOnly: true, freshAuthorizationVerified: true, installationApproval: false, installationAuthorized: false,
    explicitOverride: false, mandatoryCoverageHolds: true, keylessOriginalOnlyPreview: true, jevCredentialEnvironmentAbsent: true, modelRequests, targetCodeExecution: false }) + '\n');
}

async function childMain() {
  const fs = require('node:fs/promises'), path = require('node:path');
  const [candidate, project, archive, dependencyFile, target, mode] = process.argv.slice(2);
  const dependency = JSON.parse(await fs.readFile(dependencyFile, 'utf8'));
  if (mode === 'namespace-limit') return namespaceChild(candidate, project, archive, dependency);
  if (mode !== undefined) throw failure('cargo-library-mode');
  const result = await require(path.join(candidate, 'src/rust-go-scan')).scanRustGo(project, {
    verifyArtifacts: true, vulnerabilityCheck: false, jevReview: 'preview',
    artifactOptions: { downloadFile: async (url, destination, options) => {
      if (String(url) !== `https://crates.io/api/v1/crates/${dependency.name}/${dependency.version}/download` || options.maxBytes < (await fs.stat(archive)).size) throw new Error('fixture download mismatch');
      await fs.copyFile(archive, destination, require('node:fs').constants.COPYFILE_EXCL);
    } }
  });
  const artifact = result.artifacts?.[0], reference = artifact?.sourceCoverage?.cargoBuildReferences?.references?.[0];
  const sourcePath = `cargo/${dependency.name}@${dependency.version}/${target}`;
  if (artifact?.checksumStatus !== 'verified' || artifact?.sha256 !== dependency.checksum) throw failure('cargo-library-checksum');
  if (artifact?.identityStatus !== 'matched') throw failure('cargo-library-identity');
  if (reference?.status !== 'collected' || !Object.hasOwn(result.sourceFiles, sourcePath)) throw failure('cargo-library-reference');
  if (result.report.findings.some(f => f.category === 'code-execution' || f.category === 'go-environment-http-post')) throw failure('cargo-library-native-context');
  if (result.report.verdict !== 'review' || result.installationApproval !== false) throw failure('cargo-library-verdict');
  if (result.jevReview?.status !== 'preview') throw failure('cargo-library-jev-preview');
  process.stdout.write(JSON.stringify({ passed: true, verdict: 'review', sourceCaptured: true, contentReturned: false, checksumVerified: true, identityMatched: true, buildReference: 'collected', installationApproval: false, jevPreview: true, targetCodeExecution: false }) + '\n');
}

module.exports = { allowFixtureArchiveCommand, guardSource, runCargoLibraryCases, runCargoNamespaceCase };
if (require.main === module) childMain().catch(error => {
  process.stderr.write(JSON.stringify({ passed: false, error: /^cargo-library-[a-z-]{1,60}$/.test(error.code || '') ? error.code : 'cargo-library-scan' }) + '\n'); process.exitCode = 1;
});
