'use strict';
// Trusted inert fixture harness. The scanner is loaded from the packed artifact.
const fs = require('node:fs/promises'), path = require('node:path');
const { guardSource } = require('./packed-cargo-library-smoke');
function fail(code) { const error = new Error(code); error.code = code; throw error; }
async function runActionsArtifactCase({ candidate, temp, command, deniedPath }) {
  const directory = path.join(temp, 'actions-pinned-artifact-case'); await fs.mkdir(directory, { mode: 0o700 });
  const marker = 'INERT_PINNED_ACTION_SOURCE_613872';
  const fixture = require('../test/helpers/actions-artifact-fixture').actionFixture({ files: {
    'action.yml': 'name: inert composite\nruns:\n  using: composite\n  steps:\n    - uses: ./decoy\n    - shell: bash\n      run: bash "$GITHUB_ACTION_PATH/run.sh"\n',
    'run.sh': `# ${marker}\nprintf 'inert, never executed'\n`,
    'decoy/action.yml': 'runs:\n  using: node20\n  main: decoy.js\n', 'decoy/decoy.js': 'module.exports = 1;',
    '.github/workflows/maintenance.yml': 'permissions: write-all\n'
  } });
  const archive = path.join(directory, 'fixture.tar.gz'), inputFile = path.join(directory, 'input.json');
  await fs.writeFile(archive, fixture.bytes, { flag: 'wx', mode: 0o600 });
  await fs.writeFile(inputFile, JSON.stringify(fixture.input), { flag: 'wx', mode: 0o600 });
  const tarLogPath = path.join(directory, 'trusted-tar.log'), guard = path.join(directory, 'boundary.cjs');
  await fs.writeFile(tarLogPath, '', { flag: 'wx', mode: 0o600 });
  await fs.writeFile(guard, guardSource({ profile: 'actions', tempRoot: temp, archiveBytes: fixture.bytes.length,
    archiveSha256: fixture.input.expectedArchiveSHA256, tarLogPath, deniedPath }), { flag: 'wx', mode: 0o600 });
  const result = await command(process.execPath, ['--require', guard, __filename, candidate, archive, inputFile, marker], { cwd: temp });
  if (result.code !== 0) fail('actions-artifact-library-child');
  let parsed; try { parsed = JSON.parse(result.stdout); } catch { fail('actions-artifact-library-json'); }
  if (parsed.passed !== true || await fs.readFile(tarLogPath, 'utf8') !== 'list\nextract\npermissions\n') fail('actions-artifact-library-result');
  return { ...parsed, trustedTarCommands: 2, trustedPermissionCommands: 1 };
}
async function childMain() {
  const assert = require('node:assert/strict');
  const [candidate, archive, inputFile, marker] = process.argv.slice(2);
  const input = JSON.parse(await fs.readFile(inputFile, 'utf8'));
  const { scanPinnedGithubAction } = require(path.join(candidate, 'src/actions-artifact'));
  let requests = 0;
  const result = await scanPinnedGithubAction(input, { jevReview: 'preview', jevOptions: { apiKey: '', request: () => assert.fail('unexpected model request') } },
    async (url, destination, options) => {
      requests++; assert.equal(String(url), `https://codeload.github.com/${input.owner}/${input.repository}/tar.gz/${input.revision}`);
      options.validate(url); assert.equal(options.maxRedirects, 0);
      await fs.copyFile(archive, destination, require('node:fs').constants.COPYFILE_EXCL);
    });
  assert.equal(requests, 1); assert.equal(result.report.verdict, 'review'); assert.equal(result.allowed, false);
  assert.equal(result.installationApproval, false); assert.equal(result.assessment.installationAuthorized, false);
  assert.equal(result.sourceCoverage.sourceContext, 'action-repository');
  assert.equal(result.sourceCoverage.workspaceRelativeReferencesUnresolved, 1);
  assert.deepEqual(Object.keys(result.sourceFiles).sort(), ['action.yml', 'run.sh']);
  assert.equal(result.sourceCoverage.gitObjectIntegrity.selectedPathsVerified, true);
  assert.equal(result.sourceCoverage.gitObjectIntegrity.selectedPathCount, 2);
  assert.equal(result.sourceCoverage.pinnedActionArtifact.archiveSHA256Verified, true);
  assert.equal(result.sourceCoverage.pinnedActionArtifact.repositoryVerified, false);
  assert.equal(result.sourceCoverage.pinnedActionArtifact.publisherAuthenticated, false);
  assert.equal(result.jevReview.status, 'preview');
  assert.ok(result.jevReview.request.state.excerpts.some(e => e.file === 'run.sh' && e.text === result.sourceFiles['run.sh'] && e.text.includes(marker)));
  const raw = JSON.stringify(require(path.join(candidate, 'src/surface-scans')).publicSurfaceResult(result));
  assert.ok(!raw.includes(marker)); assert.ok(!raw.includes(input.gitObjectProof.commitBase64));
  process.stdout.write(JSON.stringify({ passed: true, verdict: 'review', archiveSHA256Verified: true,
    selectedGitBytesVerified: true, selectedPathCount: 2, repositoryVerified: false, publisherAuthenticated: false,
    sourceContext: 'action-repository', workspaceReferenceUnresolved: true, maintenanceWorkflowsExcluded: true,
    originalOnlyJevPreview: true, publicSourceAndProofRedacted: true, installationAuthorized: false, targetCodeExecution: false }) + '\n');
}
module.exports = { runActionsArtifactCase };
if (require.main === module) childMain().catch(() => { process.stderr.write('{"passed":false,"error":"actions-artifact-library-failed"}\n'); process.exitCode = 1; });
