"use strict";
const test = require('node:test');
const assert = require('node:assert/strict');
const { verifyReleaseScan, verifyReleaseMetadata } = require('../scripts/verify-release');
const { reviewedDigest, verifyReviewedArchive } = require('../scripts/verify-reviewed-archive');
test('release refuses a mismatched tag or registry package before checking the archive', () => {
  const pkg = { name: 'pkgxray', version: '1.3.0' };
  const registry = { packages: [{ registryType: 'npm', identifier: 'pkgxray', version: '1.3.0' }] };
  const release = { GITHUB_EVENT_NAME: 'release', GITHUB_REF_TYPE: 'tag', GITHUB_REF_NAME: 'v1.3.0' };
  assert.doesNotThrow(() => verifyReleaseMetadata(pkg, registry, release));
  assert.doesNotThrow(() => verifyReleaseMetadata(pkg, registry));
  assert.throws(() => verifyReleaseMetadata(pkg, registry, { ...release, GITHUB_REF_NAME: 'v1.2.1' }), /tag/);
  assert.throws(() => verifyReleaseMetadata(pkg, registry, { ...release, GITHUB_REF_TYPE: 'branch' }), /tag/);
  assert.throws(() => verifyReleaseMetadata(pkg, { packages: [] }), /registry/);
  assert.throws(() => verifyReleaseMetadata(pkg, { packages: [{ ...registry.packages[0], version: '1.2.1' }] }), /versions/);
});
const digest = 'a'.repeat(64);
function fixture() {
  return { resolved: { sha256: digest }, decision: 'review',
    assessment: { checks: { source: 'disabled', vulnerabilities: 'completed' } },
    vulnerabilityPrecheck: { enabled: true, completed: true, error: null, vulnerabilityCount: 0, vulnerabilities: [] },
    report: { verdict: 'review', findings: [{ severity: 'medium', category: 'incomplete-source-scan' }] } };
}
test('release permits only the deliberate source omission after a completed clean advisory check', () => {
  assert.equal(verifyReleaseScan(fixture(), digest).verified, true);
  for (const modify of [
    s => { s.assessment.checks.vulnerabilities = 'failed'; },
    s => { s.vulnerabilityPrecheck.completed = false; },
    s => { s.vulnerabilityPrecheck.enabled = false; },
    s => { s.vulnerabilityPrecheck.error = 'provider unavailable'; },
    s => { s.vulnerabilityPrecheck.vulnerabilities = [{ id: 'fixture' }]; },
    s => { s.resolved.sha256 = 'b'.repeat(64); },
    s => { s.report.findings.push({ severity: 'medium', category: 'flow-analysis-gap' }); },
    s => { s.assessment.authorization = { explicitOverride: true }; }
  ]) { const scan = fixture(); modify(scan); assert.throws(() => verifyReleaseScan(scan, digest)); }
});

test('release checks accept a real scanned benign archive with an offline provider double', async t => {
  const fs = require('node:fs/promises'), path = require('node:path'), crypto = require('node:crypto');
  const { execFileSync } = require('node:child_process');
  const dir = await fs.mkdtemp(path.join(require('node:os').tmpdir(), 'pkgxray-release-test-'));
  t.after(() => fs.rm(dir, { recursive: true, force: true }));
  await fs.mkdir(path.join(dir, 'package'));
  await fs.writeFile(path.join(dir, 'package/package.json'), JSON.stringify({ name: 'fixture', version: '1.0.0' }));
  const archive = path.join(dir, 'package.tgz');
  execFileSync('tar', ['-czf', archive, '-C', dir, 'package']);
  const bytes = await fs.readFile(archive), hash = crypto.createHash('sha256').update(bytes).digest('hex');
  const transport = require('../src/http-client'), original = transport.requestJson;
  transport.requestJson = async url => { assert.equal(url, 'https://api.osv.dev/v1/query'); return {}; };
  t.after(() => { transport.requestJson = original; });
  const scan = await require('../src/quarantine').guardExtension('npm:fixture@1.0.0', {
    config: require('../src/config').DEFAULTS,
    artifact: { archivePath: archive, integrity: `sha256-${Buffer.from(hash, 'hex').toString('base64')}` },
    sourceScan: false, vulnerabilityCheck: true, githubMetadata: false, githubDiff: false, provenance: false
  });
  assert.equal(verifyReleaseScan(scan, hash).verified, true);
});

test('published verification waits for npm processing but remains digest-bound', async () => {
  const { verifyPublishedWithRetry } = require('../scripts/verify-release');
  let calls=0,waits=0;
  const result=await verifyPublishedWithRetry(async()=>{
    calls++;
    if(calls===1)throw Object.assign(new Error('HTTP 404'),{statusCode:404});
    if(calls===2)throw new Error('Version not found for npm package: inert-fixture@1.0.0');
    return fixture();
  },digest,{attempts:3,delayMs:0,wait:async()=>{waits++;}});
  assert.equal(result.sha256,digest);assert.equal(calls,3);assert.equal(waits,2);
});
test('published verification never retries mismatched bytes or incomplete required checks', async()=>{
  const { verifyPublishedWithRetry } = require('../scripts/verify-release');
  for(const bad of [()=>({...fixture(),resolved:{sha256:'b'.repeat(64)}}),()=>({...fixture(),vulnerabilityPrecheck:{enabled:true,completed:false,error:'outage'}})]){
    let calls=0;await assert.rejects(verifyPublishedWithRetry(async()=>{calls++;return bad();},digest,{attempts:3,delayMs:0,wait:()=>assert.fail('unexpected retry')}));assert.equal(calls,1);
  }
  let calls=0;
  await assert.rejects(verifyPublishedWithRetry(async()=>{calls++;throw new Error('Version not found for npm package: inert-fixture@1.0.0');},digest,{attempts:2,delayMs:0,wait:async()=>{}}));assert.equal(calls,2);
});

test('release publication requires the reviewed archive digest before upload', async t => {
  const fs = require('node:fs/promises'), path = require('node:path'), crypto = require('node:crypto');
  const dir = await fs.mkdtemp(path.join(require('node:os').tmpdir(), 'pkgxray-review-digest-'));
  t.after(() => fs.rm(dir, { recursive: true, force: true }));
  const archive = path.join(dir, 'archive.tgz');
  await fs.writeFile(archive, 'inert archive bytes');
  const expected = crypto.createHash('sha256').update('inert archive bytes').digest('hex');
  assert.equal(reviewedDigest('workflow_dispatch', { dryRun: 'false', inputDigest: expected }), expected);
  assert.deepEqual(await verifyReviewedArchive(archive, 'workflow_dispatch', { dryRun: 'false', inputDigest: expected }),
    { checked: true, sha256: expected });
  await assert.rejects(verifyReviewedArchive(archive, 'workflow_dispatch', {
    dryRun: 'false', inputDigest: 'a'.repeat(64)
  }), /differs/);
  assert.throws(() => reviewedDigest('workflow_dispatch', { dryRun: 'false' }), /requires/);
  assert.throws(() => reviewedDigest('workflow_dispatch', { dryRun: 'false', inputDigest: 'bad' }), /64 lowercase/);
  assert.equal(reviewedDigest('release', { releaseBody: `Patch notes\nArchive-SHA256: ${expected}\n` }), expected);
  assert.throws(() => reviewedDigest('release', {
    releaseBody: `Archive-SHA256: ${expected}\nArchive-SHA256: ${expected}`
  }), /one Archive/);
  assert.throws(() => reviewedDigest('release', { releaseBody: 'Patch notes without digest' }), /one Archive/);
  assert.deepEqual(await verifyReviewedArchive(archive, 'pull_request'), { checked: false });
});
