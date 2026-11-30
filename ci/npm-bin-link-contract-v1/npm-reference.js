'use strict';
// Pinned, local-only npm behavior observations; never executes package payloads.
const fs = require('node:fs'), path = require('node:path'), crypto = require('node:crypto'), os = require('node:os');
const { spawnSync } = require('node:child_process');
const protocol = JSON.parse(fs.readFileSync(path.join(__dirname, 'npm-reference-v1.json')));
const hash = data => crypto.createHash('sha256').update(data).digest('hex');
function worker() {
  const root = fs.mkdtempSync('/tmp/bin-reference-');
  const env = { PATH: '/usr/local/bin:/usr/bin:/bin', HOME: root, LANG: 'C', CI: 'true' };
  const run = (args, cwd) => {
    const startedAt = new Date().toISOString();
    const p = spawnSync('/usr/local/bin/npm', args, { cwd, env, encoding: 'utf8', timeout: 30000, maxBuffer: 1048576 });
    if (p.error) throw p.error;
    return { args, exit: p.status, signal: p.signal, startedAt, completedAt: new Date().toISOString(), stdoutSha256: hash(p.stdout), stderrSha256: hash(p.stderr), stderr: p.stderr };
  };
  const version = run(['--version'], root);
  if (version.exit !== 0 || process.version !== 'v22.23.3') throw new Error('Reference runtime mismatch');
  const npmVersion = spawnSync('/usr/local/bin/npm', ['--version'], { env, encoding: 'utf8' }).stdout.trim();
  if (npmVersion !== '10.9.9') throw new Error('Reference npm mismatch');
  const rows = [];
  for (let i = 1; i <= 7; i++) {
    const id = 'BR-' + String(i).padStart(3, '0'), dir = path.join(root, id); fs.mkdirSync(dir);
    const artifacts = [];
    function pack(name, version, bin, dependencies = {}, missing = false) {
      const target = path.join(dir, 'archives', String(artifacts.length)), source = path.join(target, 'package'); fs.mkdirSync(source, { recursive: true });
      const manifest = { name, version, dependencies, ...(bin === null ? {} : { bin }), scripts: { postinstall: 'node lifecycle-marker.js' } };
      fs.writeFileSync(path.join(source, 'package.json'), JSON.stringify(manifest));
      if (!missing) fs.writeFileSync(path.join(source, 'cli.js'), 'module.exports = 42;\n');
      fs.writeFileSync(path.join(source, 'second.js'), 'module.exports = 43;\n');
      fs.writeFileSync(path.join(source, 'lifecycle-marker.js'), "require('node:fs').writeFileSync(" + JSON.stringify(path.join(root, 'LIFECYCLE_RAN')) + ",'unexpected');\n");
      const archive = path.join(target, 'archive.tgz');
      const tar = spawnSync('/bin/tar', ['-czf', archive, '-C', target, 'package'], { env });
      if (tar.status !== 0) throw new Error('Reference inert tar creation failed');
      artifacts.push({ manifest, archiveSha256: hash(fs.readFileSync(archive)), archive });
      return 'file:' + archive;
    }
    let dependencies;
    if (i === 1) dependencies = { '@fixture/scoped': pack('@fixture/scoped', '1.0.0', './cli.js') };
    else if (i === 2) dependencies = { multi: pack('multi', '1.0.0', { first: 'cli.js', second: 'second.js' }) };
    else if (i === 3 || i === 6) {
      const child1 = pack('child', '1.0.0', { tool: 'cli.js' });
      const child2 = pack('child', '2.0.0', i === 6 ? { tool: 'second.js' } : null);
      dependencies = { parent: pack('parent', '1.0.0', null, { child: child1 }), child: child2 };
    } else if (i === 4 || i === 5) {
      const a = pack('provider-a', '1.0.0', { tool: 'cli.js' }), b = pack('provider-b', '1.0.0', { tool: 'second.js' });
      dependencies = i === 4 ? { 'provider-a': a, 'provider-b': b } : { 'provider-b': b, 'provider-a': a };
    } else dependencies = { missing: pack('missing', '1.0.0', { tool: 'cli.js' }, {}, true) };
    const manifest = { name: 'inert-reference-project', version: '1.0.0', dependencies, scripts: { postinstall: 'node absent-root-marker.js' } };
    fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify(manifest));
    const flags = ['--offline', '--ignore-scripts', '--no-audit', '--no-fund', '--no-update-notifier', '--cache=' + path.join(dir, 'cache')];
    const lock = run(['install', '--package-lock-only', ...flags], dir);
    if (lock.exit !== 0) throw new Error('Reference lock failed:' + lock.stderr);
    const installed = run(['ci', ...flags], dir);
    const links = {};
    function walk(directory) {
      if (!fs.existsSync(directory)) return;
      for (const item of fs.readdirSync(directory, { withFileTypes: true })) {
        const file = path.join(directory, item.name), rel = path.relative(dir, file).split(path.sep).join('/');
        if (item.isSymbolicLink()) links[rel] = { linkText: fs.readlinkSync(file), resolved: path.relative(dir, fs.realpathSync(file)).split(path.sep).join('/') };
        else if (item.isDirectory()) walk(file);
      }
    }
    walk(path.join(dir, 'node_modules'));
    const actual = Object.fromEntries(Object.entries(links).map(([n, v]) => [n, v.resolved]));
    let expected = {};
    if (i === 1) expected = { 'node_modules/.bin/scoped': 'node_modules/@fixture/scoped/cli.js' };
    if (i === 2) expected = { 'node_modules/.bin/first': 'node_modules/multi/cli.js', 'node_modules/.bin/second': 'node_modules/multi/second.js' };
    if (i === 3) expected = { 'node_modules/parent/node_modules/.bin/tool': 'node_modules/parent/node_modules/child/cli.js' };
    if (i === 6) expected = { 'node_modules/.bin/tool': 'node_modules/child/second.js', 'node_modules/parent/node_modules/.bin/tool': 'node_modules/parent/node_modules/child/cli.js' };
    let matched = i === 7 || JSON.stringify(Object.entries(actual).sort()) === JSON.stringify(Object.entries(expected).sort());
    if (i === 4 || i === 5) matched = Object.keys(actual).length === 1 && ['node_modules/provider-a/cli.js', 'node_modules/provider-b/second.js'].includes(actual['node_modules/.bin/tool']);
    const markerAbsent = !fs.existsSync(path.join(root, 'LIFECYCLE_RAN'));
    rows.push({ id, matchedFrozenReference: matched && markerAbsent && installed.exit === 0, scriptsExecuted: 0, markerAbsent, lockProcess: lock, installProcess: installed, artifacts, projectManifest: manifest, lock: JSON.parse(fs.readFileSync(path.join(dir, 'package-lock.json'))), links, observationOnly: i === 7 });
  }
  console.log(JSON.stringify({ schemaVersion: 1, referenceOnly: true, readinessGateClaim: false, node: process.version, npm: npmVersion, uid: process.getuid(), networkInterfaces: Object.keys(os.networkInterfaces()), networkSyscallsMeasured: false, status: fs.readFileSync('/proc/self/status', 'utf8').split('\n').filter(x => /^(Uid|Gid|Cap|NoNewPrivs)/.test(x)), rows, passed: rows.filter(r => r.matchedFrozenReference).length, total: rows.length, skipped: 0 }));
}
if (process.argv.includes('--worker')) worker();
else {
  const args = ['run', '--rm', '--pull=never', '-i', '--network', 'none', '--user', '10001:10001', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges', '--read-only', '--pids-limit', '128', '--memory', '256m', '--tmpfs', '/tmp:rw,nosuid,size=128m,uid=10001,gid=10001,mode=0700', '--entrypoint', '/usr/local/bin/node', protocol.image, '-', '--worker'];
  const startedAt = new Date().toISOString();
  // Worker source is trusted harness text, never a package payload.
  const code = fs.readFileSync(__filename, 'utf8').replace("const protocol = JSON.parse(fs.readFileSync(path.join(__dirname, 'npm-reference-v1.json')));", 'const protocol = ' + JSON.stringify(protocol) + ';');
  const p = spawnSync('docker', args, { input: code, encoding: 'utf8', timeout: 180000, maxBuffer: 4194304 });
  if (p.status !== 0) throw new Error('Reference Docker failed: ' + p.stderr);
  const result = JSON.parse(p.stdout); result.hostExecution = { args, startedAt, completedAt: new Date().toISOString(), exit: p.status, stdoutSha256: hash(p.stdout), stderrSha256: hash(p.stderr), scriptSha256: hash(fs.readFileSync(__filename)) };
  console.log(JSON.stringify(result, null, 2)); process.exitCode = result.passed === result.total ? 0 : 1;
}
