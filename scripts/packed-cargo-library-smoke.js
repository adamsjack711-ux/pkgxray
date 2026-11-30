'use strict';

// Trusted test harness only; this file is not shipped as scanner runtime.
function allowFixtureTar(command, args, options, config, state) {
  const fs = require('node:fs'), path = require('node:path'), crypto = require('node:crypto');
  try {
    if (command !== '/usr/bin/tar' || !Array.isArray(args) || options?.shell || options?.detached) return false;
    const env = options?.env || {};
    if (Object.keys(env).sort().join(',') !== 'LANG,LC_ALL,PATH' || env.PATH !== '/usr/bin:/bin' || env.LANG !== 'C' || env.LC_ALL !== 'C') return false;
    const archive = args[1], workspace = typeof archive === 'string' ? path.dirname(archive) : '';
    if (!path.isAbsolute(workspace) || path.dirname(workspace) !== config.tempRoot || !/^pkgxray-cargo-artifact-[A-Za-z0-9]+$/.test(path.basename(workspace)) || path.basename(archive) !== 'artifact.crate') return false;
    const directory = fs.lstatSync(workspace), file = fs.lstatSync(archive);
    if (!directory.isDirectory() || (directory.mode & 0o777) !== 0o700 || fs.realpathSync(workspace) !== workspace || !file.isFile() || file.nlink !== 1 || file.size !== config.archiveBytes || fs.realpathSync(archive) !== archive) return false;
    if (crypto.createHash('sha256').update(fs.readFileSync(archive)).digest('hex') !== config.archiveSha256) return false;
    if (args.length === 2 && args[0] === '-tvzf' && !state.listed) { state.listed = archive; return 'list'; }
    const destination = path.join(workspace, 'source');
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
const child=require('node:child_process'),spawn=child.spawn,state={},allow=${allowFixtureTar.toString()};for(const key of ['spawnSync','exec','execSync','execFile','execFileSync','fork'])child[key]=deny;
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
    let parsed; try { parsed = JSON.parse(result.stdout); } catch { throw new Error('packed-cargo-library-json'); }
    if (result.code !== 0 || parsed.passed !== true || await fs.readFile(tarLogPath, 'utf8') !== 'list\nextract\n') throw new Error('packed-cargo-library-expectation');
    rows.push({ id: fixture.id, ...parsed, trustedTarCommands: 2 });
  }
  return rows;
}

async function childMain() {
  const fs = require('node:fs/promises'), path = require('node:path');
  const [candidate, project, archive, dependencyFile, target] = process.argv.slice(2);
  const dependency = JSON.parse(await fs.readFile(dependencyFile, 'utf8'));
  const result = await require(path.join(candidate, 'src/rust-go-scan')).scanRustGo(project, {
    verifyArtifacts: true, vulnerabilityCheck: false, jevReview: 'preview',
    artifactOptions: { downloadFile: async (url, destination, options) => {
      if (String(url) !== `https://crates.io/api/v1/crates/${dependency.name}/${dependency.version}/download` || options.maxBytes < (await fs.stat(archive)).size) throw new Error('fixture download mismatch');
      await fs.copyFile(archive, destination, require('node:fs').constants.COPYFILE_EXCL);
    } }
  });
  const artifact = result.artifacts?.[0], reference = artifact?.sourceCoverage?.cargoBuildReferences?.references?.[0];
  const sourcePath = `cargo/${dependency.name}@${dependency.version}/${target}`;
  if (result.report.verdict !== 'review' || result.installationApproval !== false || artifact?.checksumStatus !== 'verified' || artifact?.sha256 !== dependency.checksum || artifact?.identityStatus !== 'matched' || reference?.status !== 'collected' || !Object.hasOwn(result.sourceFiles, sourcePath) || result.report.findings.some(f => f.category === 'code-execution' || f.category === 'go-environment-http-post') || result.jevReview?.status !== 'preview') throw new Error('packed Cargo library expectation');
  process.stdout.write(JSON.stringify({ passed: true, verdict: 'review', sourceCaptured: true, contentReturned: false, checksumVerified: true, identityMatched: true, buildReference: 'collected', installationApproval: false, jevPreview: true, targetCodeExecution: false }) + '\n');
}

module.exports = { allowFixtureTar, guardSource, runCargoLibraryCases };
if (require.main === module) childMain().catch(() => { process.stderr.write('Packed Cargo library smoke failed.\n'); process.exitCode = 1; });
