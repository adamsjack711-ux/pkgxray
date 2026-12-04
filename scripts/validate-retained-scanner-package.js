#!/usr/bin/env node
'use strict';
// Explicit maintainer-only retained artifact route; never an SDK/MCP override.
const fs = require('node:fs/promises');
const path = require('node:path');
const os = require('node:os');
const { spawn } = require('node:child_process');
const archive = require('./retained-package-archive');
const smoke = require('./validate-scanner-package');
const artifact = require('../src/artifact');
const ROOT = path.resolve(__dirname, '..');
const KEYS = ['run', 'archivePath', 'archiveSha256', 'sourceRoot', 'sourceRevision', 'sourceBuildId', 'output'];
const fail = archive.fail;
function category(error) {
  return /^(?:retained-)?[a-z]+(?:-[a-z0-9]+)+$/.test(error?.code || '') ? error.code : 'retained-check-failed';
}
function snapshot(input) {
  if (!input || Object.getPrototypeOf(input) !== Object.prototype || Object.keys(input).length !== KEYS.length ||
      Object.keys(input).some(key => !KEYS.includes(key))) fail('retained-arguments');
  const out = {};
  for (const key of KEYS) {
    const descriptor = Object.getOwnPropertyDescriptor(input, key);
    if (!descriptor || !Object.hasOwn(descriptor, 'value')) fail('retained-arguments');
    out[key] = descriptor.value;
  }
  const absolute = key => typeof out[key] === 'string' && path.isAbsolute(out[key]) && path.normalize(out[key]) === out[key];
  if (out.run !== true || !['archivePath', 'sourceRoot', 'output'].every(absolute) ||
      !['archiveSha256', 'sourceRevision', 'sourceBuildId'].every(key => typeof out[key] === 'string') ||
      !/^[a-f0-9]{64}$/.test(out.archiveSha256) || !/^[a-f0-9]{40}$/.test(out.sourceRevision) ||
      !/^[a-f0-9]{64}$/.test(out.sourceBuildId)) fail('retained-arguments');
  return Object.freeze(out);
}
function parseArgs(args) {
  if (!args.length) return { run: false };
  const out = {}, keys = { '--archive': 'archivePath', '--archive-sha256': 'archiveSha256',
    '--source-root': 'sourceRoot', '--source-revision': 'sourceRevision',
    '--source-build-id': 'sourceBuildId', '--output': 'output' };
  for (let index = 0; index < args.length; index++) {
    if (args[index] === '--run' && !Object.hasOwn(out, 'run')) out.run = true;
    else {
      const key = keys[args[index]];
      if (!key || Object.hasOwn(out, key) || !args[index + 1] || args[index + 1].startsWith('--')) fail('retained-arguments');
      out[key] = args[++index];
    }
  }
  return snapshot(out);
}
function capture(file, args, { cwd = ROOT, env, timeoutMs = 20000, maxBytes = 4 * 1024 * 1024 } = {}) {
  const deadline = Date.now() + timeoutMs;
  archive.left(deadline);
  return new Promise((resolve, reject) => {
    let child;
    try { child = spawn(file, args, { cwd, env, detached: true, stdio: ['ignore', 'pipe', 'pipe'] }); }
    catch { fail('retained-child-start'); }
    let output = '', stderr = '', bytes = 0, failure;
    const stop = code => {
      if (failure) return;
      failure = code;
      try { process.kill(-child.pid, 'SIGKILL'); } catch {}
      child.stdout.destroy(); child.stderr.destroy();
    };
    const timer = setTimeout(() => stop('retained-child-timeout'), Math.max(1, deadline - Date.now()));
    child.stdout.on('data', chunk => {
      if ((bytes += chunk.length) > maxBytes) stop('retained-child-output');
      else output += chunk.toString();
    });
    child.stderr.on('data', chunk => {
      if ((bytes += chunk.length) > maxBytes) stop('retained-child-output');
      else stderr += chunk.toString();
    });
    child.on('error', () => stop('retained-child-start'));
    child.on('close', (code, signal) => {
      clearTimeout(timer);
      try { process.kill(-child.pid, 'SIGKILL'); } catch {}
      if (failure) return reject(Object.assign(new Error(failure), { code: failure }));
      resolve({ code, signal, stdout: output, stderr });
    });
  });
}
async function git(root, args, env, deadline) {
  archive.left(deadline);
  const result = await capture('/usr/bin/git', ['--no-optional-locks', '-c', 'core.hooksPath=/dev/null',
    '-c', 'core.fsmonitor=false', '-c', 'core.autocrlf=false', '-C', root, ...args], {
    env: { ...env, GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '/dev/null',
      GIT_TERMINAL_PROMPT: '0', GIT_OPTIONAL_LOCKS: '0' },
    timeoutMs: Math.min(20000, deadline - Date.now()), maxBytes: 1024 * 1024
  });
  archive.left(deadline);
  if (result.code !== 0) fail('retained-source-git');
  return result.stdout;
}
async function sourceIdentity(root, expectedRevision, expectedBuild, env, deadline) {
  if (await fs.realpath(root) !== root) fail('retained-source-path');
  const revision = (await git(root, ['rev-parse', '--verify', 'HEAD'], env, deadline)).trim();
  const status = await git(root, ['status', '--porcelain', '--untracked-files=all'], env, deadline);
  if (revision !== expectedRevision || status !== '') fail('retained-source-git');
  const tracked = new Set((await git(root, ['ls-files', '-z'], env, deadline)).split('\0').filter(Boolean));
  const build = await archive.boundedBuildId(root, tracked, deadline);
  archive.left(deadline);
  if (build !== expectedBuild) fail('retained-source-build');
  return { revision, build, tracked };
}
async function runRetainedSmoke(input = { run: false }) {
  if (input && Object.getPrototypeOf(input) === Object.prototype && Object.keys(input).length === 1 &&
      Object.getOwnPropertyDescriptor(input, 'run')?.value === false) {
    return { schema: 'pkgxray-retained-packed-smoke-v1', mode: 'plan',
      requires: 'explicit run/archive/source pins', scope: 'trusted-maintainer-harness-only', productOverride: false };
  }
  let temp;
  try {
    if (process.platform === 'win32') fail('retained-posix-required');
    const options = snapshot(input), deadline = Date.now() + 120000;
    await archive.privateDir(path.dirname(options.output));
    if (options.output === options.archivePath || [options.sourceRoot, ROOT].some(root =>
      options.output === root || options.output.startsWith(root + path.sep))) fail('retained-output-path');
    try { await fs.lstat(options.output); fail('retained-output-exists'); }
    catch (error) { if (error.code !== 'ENOENT') throw error; }
    temp = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), 'pkgxray-retained-smoke-')));
    await fs.chmod(temp, 0o700);
    const env = { PATH: [path.dirname(process.execPath), '/usr/bin', '/bin'].join(path.delimiter),
      HOME: temp, TMPDIR: temp, XDG_CONFIG_HOME: temp, XDG_CACHE_HOME: temp,
      PKGXRAY_SURFACE_SCANS: '1', PKGXRAY_JEV_REVIEW: '0', TYPESAFE_API_KEY: 'test-only',
      npm_config_offline: 'true', npm_config_update_notifier: 'false', npm_config_audit: 'false' };
    const source = await sourceIdentity(options.sourceRoot, options.sourceRevision, options.sourceBuildId, env, deadline);
    const harnessRevision = (await git(ROOT, ['rev-parse', 'HEAD'], env, deadline)).trim();
    if (await git(ROOT, ['status', '--porcelain', '--untracked-files=all'], env, deadline) !== '') fail('retained-harness-dirty');
    if (artifact.BUILD_ID !== options.sourceBuildId) fail('retained-harness-runtime-differs');

    const raw = await archive.readRegular(options.archivePath, archive.LIMITS.archiveBytes, deadline, { privateFile: true });
    const parsed = archive.parseArchive(raw.bytes, options.archiveSha256, { deadline });
    // Every archive file is verified before creating the extracted SDK tree.
    const tracked = source.tracked;
    const snapshots = await archive.verifySource(parsed, options.sourceRoot, tracked, deadline);
    const candidate = await archive.materialize(parsed, path.join(temp, 'package'), deadline);
    await archive.recheckSources(snapshots, options.sourceRoot, deadline);
    const again = await archive.readRegular(options.archivePath, archive.LIMITS.archiveBytes, deadline, { privateFile: true });
    if (!archive.sameIdentity(raw.identity, again.identity) || archive.hash(again.bytes) !== options.archiveSha256) fail('retained-archive-changed');
    const modules = await smoke.verifyRuntimeModules(candidate);
    const packageInfo = JSON.parse(await fs.readFile(path.join(options.sourceRoot, 'package.json'), 'utf8'));
    const candidateInfo = JSON.parse(await fs.readFile(path.join(candidate, 'package.json'), 'utf8'));
    if (candidateInfo.version !== packageInfo.version) fail('retained-package-version');
    const packedBuildId = await archive.boundedBuildId(candidate, tracked, deadline);
    if (packedBuildId !== source.build) fail('retained-packed-build');
    const remaining = () => { archive.left(deadline); return deadline - Date.now(); };
    const command = (file, args, overrides = {}) => capture(file, args, {
      cwd: ROOT, env, ...overrides, timeoutMs: Math.min(overrides.timeoutMs || 20000, remaining())
    });
    const record = await smoke.runPreparedChecks({ candidate, temp, env, command, remaining,
      sourceRevision: source.revision, packageInfo, sourceBuildId: source.build, packedBuildId,
      archiveSHA256: options.archiveSha256, archiveBytes: raw.bytes.length, modules });

    await archive.recheckSources(snapshots, options.sourceRoot, deadline);
    await sourceIdentity(options.sourceRoot, options.sourceRevision, options.sourceBuildId, env, deadline);
    const final = await archive.readRegular(options.archivePath, archive.LIMITS.archiveBytes, deadline, { privateFile: true });
    if (!archive.sameIdentity(raw.identity, final.identity) || archive.hash(final.bytes) !== options.archiveSha256) fail('retained-archive-changed');
    Object.assign(record, { schema: 'pkgxray-retained-packed-smoke-v1', archiveMode: 'explicit-retained-archive',
      harnessRevision, runtimeCandidateRevision: source.revision, sourceCleanBeforeAndAfter: true,
      gitTrackedArchiveFilesVerified: parsed.files.length, allArchiveFilesSourceByteMatched: true,
      archiveExternallyPinned: true, publisherAuthenticated: false, limits: archive.LIMITS });
    await fs.rm(temp, { recursive: true, force: true });
    temp = null;
    const bytes = Buffer.from(JSON.stringify(record, null, 2) + '\n');
    if (bytes.length > 4 * 1024 * 1024) fail('retained-output-cap');
    await archive.exclusive(options.output, bytes, deadline);
    return record;
  } catch (error) { throw Object.assign(new Error(category(error)), { code: category(error) }); }
  finally {
    if (temp) {
      try { await fs.rm(temp, { recursive: true, force: true }); }
      catch { fail('retained-cleanup'); }
    }
  }
}
module.exports = { runRetainedSmoke, parseArgs, snapshot, capture, sourceIdentity };
if (require.main === module) {
  Promise.resolve().then(() => runRetainedSmoke(parseArgs(process.argv.slice(2))))
    .then(result => process.stdout.write(JSON.stringify(result, null, 2) + '\n'))
    .catch(error => { process.stderr.write(JSON.stringify({ passed: false, error: category(error) }) + '\n'); process.exitCode = 1; });
}
