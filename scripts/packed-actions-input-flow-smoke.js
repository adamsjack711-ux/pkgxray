'use strict';
// Trusted inert smoke harness, never scanner runtime. The parent launches this
// under its deny-all network/process guard and supplies the extracted package.
async function runActionsInputFlowCases({ candidate, root }) {
  const assert = require('node:assert/strict');
  const fs = require('node:fs/promises'), path = require('node:path');
  const { gitProofFixture } = require('../test/helpers/git-proof-fixture');
  const { scanLocalSurface, publicSurfaceResult } = require(path.join(candidate, 'src/surface-scans'));
  const { authorizationFor } = require(path.join(candidate, 'src/approval-policy'));
  const { MODEL } = require(path.join(candidate, 'src/jev-review'));
  const container = path.join(root, 'actions-input-flow-smoke');
  await fs.mkdir(container, { mode: 0o700 });
  const parentPackage = path.join(container, 'package.json');
  await fs.writeFile(parentPackage, '{"type":"module"}', { flag: 'wx', mode: 0o600 });
  const cp = "const cp=require('node:child_process');", input = 'process.env.INPUT_PAYLOAD';
  const definitions = [
    { id: 'cjs-import-roles', main: 'main.js',
      source: cp + `const forward=require('./helper.cjs');const value=forward(${input});cp.exec(value);cp.execFile(value,[]);cp.spawn('sh',['-c',value]);fetch('https://example.invalid/inert',{method:'POST',body:value});`,
      extra: { 'helper.cjs': 'module.exports=function(value){return value.trim();};', 'package.json': '{"type":"commonjs"}' },
      roles: ['executable-path', 'interpreter-code', 'request-body', 'shell-command'], phases: ['main'], imports: 2 },
    { id: 'esm-import-async', main: 'main.mjs',
      source: "import {spawn} from 'node:child_process';import {read} from './helper.mjs';async function forward(value){return value;}spawn('node',['--eval',await forward(read())]);",
      extra: { 'helper.mjs': `export function read(){return ${input};}` },
      roles: ['interpreter-code'], phases: ['main'], imports: 1 },
    { id: 'lifecycle-roots', main: 'main.cjs', source: cp + `cp.exec(${input});`,
      extra: { 'pre.cjs': cp + `cp.exec(${input});`, 'post.cjs': cp + `cp.exec(${input});` }, lifecycle: true,
      roles: ['shell-command', 'shell-command', 'shell-command'], phases: ['main', 'post', 'pre'], imports: 0 },
    { id: 'data-and-literal-negative', main: 'main.cjs',
      source: cp + `const value=${input};cp.execFile('ordinary-tool',[value],{shell:false});fetch('https://example.invalid/inert',{method:'POST',body:'public',headers:{Authorization:value}});let replacement=value;replacement='inert literal';cp.exec(replacement);function dormant(){cp.exec(value);}`,
      roles: [], phases: [], imports: 0 },
    { id: 'outside-package-context', main: 'main.js', source: cp + `cp.exec(${input});`,
      roles: [], phases: [], imports: 0, unknownFormat: true },
    { id: 'repository-caller-unknown', main: 'main.cjs', source: cp + `cp.exec(${input});fetch('https://example.invalid/inert',{method:'POST',body:${input}});`,
      roles: ['shell-command'], phases: ['main'], imports: 0, repository: true },
    { id: 'large-physical-cjs', main: 'main.cjs', largePhysical: true,
      source: '/*' + 'q'.repeat(1280 * 1024) + '*/\n' + `const {execFile}=require('node:child_process');execFile('node',['--eval',${input}]);`,
      roles: ['interpreter-code'], phases: ['main'], imports: 0 }
  ];
  const rows = [];
  let outsideReads = 0;
  const originalOpen = fs.open;
  fs.open = async function (file, ...args) {
    if (file === parentPackage) { outsideReads++; throw new Error('packed-input-outside-package-read'); }
    return originalOpen.call(this, file, ...args);
  };
  try {
    for (const [caseIndex, definition] of definitions.entries()) {
      const directory = path.join(container, definition.id), prefix = definition.repository ? '' : 'local/';
      await fs.mkdir(directory, { mode: 0o700 });
      const marker = `opaque-packed-source-${caseIndex}-4062`;
      const metadata = `# ${marker}\nname: inert packed fixture\ninputs:\n  payload:\n    default: inert default\nruns:\n  using: node20\n  main: ${definition.main}\n` + (definition.lifecycle ? '  pre: pre.cjs\n  post: post.cjs\n' : '');
      const action = { [`${prefix}action.yml`]: metadata, [`${prefix}${definition.main}`]: `${definition.source}\n// ${marker}\n`,
        ...Object.fromEntries(Object.entries(definition.extra || {}).map(([file, text]) => [prefix + file, text])) };
      const proof = gitProofFixture(action);
      const workflow = `on: pull_request_target\njobs:\n  check:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@${'a'.repeat(40)}\n        with:\n          ref: ${proof.expectedRevision}\n      - uses: ./local\n        with:\n          payload: \${{ secrets.OPAQUE_CONTEXT }}\n`;
      const originals = { ...action, ...(!definition.repository ? { '.github/workflows/check.yml': workflow } : {}) };
      for (const [file, text] of Object.entries(originals)) {
        await fs.mkdir(path.dirname(path.join(directory, file)), { recursive: true, mode: 0o700 });
        await fs.writeFile(path.join(directory, file), text, { flag: 'wx', mode: 0o600 });
      }
      const options = { expectedActionGitRevision: proof.expectedRevision, actionGitObjectProof: proof.proof,
        ...(definition.repository ? { sourceContext: 'action-repository' } : {}),
        ...(definition.largePhysical ? { inspectLargeInputFlows: true } : {}) };
      const scan = additions => scanLocalSurface('actions', directory, { ...options, ...additions });
      const plain = await scan();
      const flowFindings = plain.report.findings.filter(finding => finding.category === 'actions-declared-input-flow');
      const roles = flowFindings.map(finding => /sink ([a-z-]+)/.exec(finding.snippet)?.[1]).sort();
      const phases = [...new Set(flowFindings.map(finding => /lifecycle (main|pre|post)/.exec(finding.snippet)?.[1]))].sort();
      assert.deepEqual(roles, definition.roles); assert.deepEqual(phases, definition.phases);
      assert.ok(flowFindings.every(finding => finding.severity === 'medium'));
      assert.equal(plain.report.verdict, 'review');
      assert.equal(plain.sourceCoverage.actionInputIntegrity.selectedPathsVerified, true);
      assert.equal(plain.sourceCoverage.actionInputIntegrity.importFiles, definition.imports);
      assert.equal(plain.sourceCoverage.actionInputIntegrity.selectedPathCount, Object.keys(action).length);
      assert.equal(plain.sourceCoverage.actionInputIntegrity.selectedBytes, Object.values(action).reduce((sum, text) => sum + Buffer.byteLength(text), 0));
      if (definition.largePhysical) {
        const physicalBytes = Buffer.byteLength(action[prefix + definition.main]), coverage = plain.sourceCoverage.largeInputFlows;
        assert.ok(physicalBytes > 1024 * 1024 && physicalBytes <= 4 * 1024 * 1024);
        assert.equal(coverage.requested, true); assert.equal(coverage.stagedFiles, 1); assert.equal(coverage.stagedBytes, physicalBytes);
        assert.equal(coverage.parsedFiles, 1); assert.equal(coverage.parsedBytes, physicalBytes); assert.equal(coverage.bundlerModulesModeled, false);
        assert.equal(plain.sourceCoverage.actionInputFlows.filesParsed, 1); assert.equal(plain.sourceCoverage.actionInputFlows.limits.maxFileBytes, 1024 * 1024);
        assert.equal(Object.hasOwn(plain.sourceCoverage, 'largeEntrypoints'), false);
      } else assert.equal(Object.hasOwn(plain.sourceCoverage, 'largeInputFlows'), false);
      for (const key of ['workflowSourceAuthenticated', 'publisherAuthenticated', 'wholeRepositoryVerified']) assert.equal(plain.sourceCoverage.actionInputIntegrity[key], false);
      assert.equal(plain.sourceCoverage.actionInputFlows.factCount, definition.roles.length);
      if (definition.unknownFormat) {
        assert.ok(plain.sourceCoverage.actionInputFlows.gapCounts['module-format'] > 0);
        assert.ok(plain.sourceCoverage.actionInputFlows.collectionGapCounts['outside-root-package-context'] > 0);
      }
      if (definition.repository) assert.ok(flowFindings.every(finding => finding.snippet.includes('origin caller-unknown')));
      assert.deepEqual(Object.keys(plain.sourceFiles).sort(), Object.keys(originals).sort());
      for (const [file, text] of Object.entries(originals)) assert.equal(plain.sourceFiles[file], text);
      for (const file of Object.keys(definition.extra || {})) if (!['pre.cjs', 'post.cjs'].includes(file)) assert.equal(plain.sourceCoverage.runtimeFiles.includes(prefix + file), false);
      const staticReport = structuredClone(plain.report), authorization = authorizationFor(plain.report, { sourceCoverage: plain.sourceCoverage });
      let mockedRequests = 0;
      const verify = result => {
        assert.deepEqual(result.report, staticReport);
        assert.deepEqual(result.assessment.authorization, authorization);
        assert.deepEqual(authorizationFor(result.report, { sourceCoverage: result.sourceCoverage }), authorization);
        assert.equal(result.allowed, false); assert.equal(result.installationApproval, false);
        assert.equal(result.assessment.installationAuthorized, false);
        assert.deepEqual(result.sourceCoverage.actionInputFlows, plain.sourceCoverage.actionInputFlows);
        assert.deepEqual(result.sourceCoverage.actionInputIntegrity, plain.sourceCoverage.actionInputIntegrity);
        if (definition.largePhysical) {
          assert.deepEqual(result.sourceCoverage.largeInputFlows, plain.sourceCoverage.largeInputFlows);
          const publicCoverage = publicSurfaceResult(result).sourceCoverage.largeInputFlows;
          assert.equal(publicCoverage.parsedFiles, 1); assert.equal(publicCoverage.bundlerModulesModeled, false);
          assert.equal(publicCoverage.complete, false); assert.equal(publicCoverage.executionObserved, false); assert.equal(publicCoverage.installationAuthorized, false);
        }
        assert.deepEqual(Object.keys(result.sourceFiles).sort(), Object.keys(originals).sort());
        for (const [file, text] of Object.entries(originals)) assert.equal(result.sourceFiles[file], text);
        for (const key of ['complete', 'actualValuesResolved', 'executionObserved', 'installationAuthorized']) assert.equal(result.sourceCoverage.actionInputFlows[key], false);
        const publicResult = publicSurfaceResult(result), raw = JSON.stringify(publicResult);
        assert.equal(Object.hasOwn(publicResult, 'sourceFiles'), false);
        for (const privateValue of [marker, 'INPUT_PAYLOAD', 'OPAQUE_CONTEXT', proof.proof.commitBase64]) assert.equal(raw.includes(privateValue), false);
        for (const key of ['actualValuesResolved', 'executionObserved', 'installationAuthorized']) assert.equal(publicResult.sourceCoverage.actionInputFlows[key], false);
      };
      verify(plain);
      const originalWire = body => {
        assert.deepEqual(Object.keys(body.state), ['excerpts']);
        for (const excerpt of body.state.excerpts) assert.equal(excerpt.text, originals[excerpt.file].slice(excerpt.startOffset, excerpt.endOffset));
        const raw = JSON.stringify(body);
        for (const privateField of ['bindingSha256', 'actionGitObjectProof', 'moduleFormats', 'moduleReferences']) assert.equal(raw.includes(privateField), false);
      };
      const preview = await scan({ jevReview: 'preview', jevOptions: { apiKey: '', request: () => assert.fail('packed-input-preview-request') } });
      verify(preview); assert.equal(preview.jevReview.status, 'preview');
      assert.ok(preview.jevReview.requests.length > 0 && preview.jevReview.requests.length <= 8);
      for (const body of preview.jevReview.requests) originalWire(body);
      for (const probability of [0, 1, null]) {
        let caseRequests = 0, wireFailures = 0;
        const result = await scan({ jevReview: 'live', jevOptions: { apiKey: 'trusted-inert-mock-key', request: async (url, request) => {
          mockedRequests++; caseRequests++;
          assert.equal(url, 'https://api.typesafe.ai/v1/systemone');
          assert.equal(request.method, 'POST'); assert.equal(request.maxBytes, 65536); assert.equal(request.timeoutMs, 15000);
          assert.ok(caseRequests <= 8); const body = JSON.parse(request.body);
          try { originalWire(body); } catch(error) { wireFailures++;throw error; }
          if (probability === null) throw new Error('inert packed mock failure');
          return { model: MODEL, answers: Object.fromEntries(Object.keys(body.questions).map(id => [id, { type: 'noul', noul: probability }])), usage: { input_tokens: 1, output_tokens: 1 } };
        } } });
        verify(result); assert.ok(caseRequests > 0); assert.equal(wireFailures, 0);
        assert.equal(result.jevReview.status, probability === null ? 'unavailable' : 'completed');
      }
      let proofRejections = 0;
      if (definition.id === 'cjs-import-roles') {
        let forbiddenRequests = 0;
        const forbiddenJev = { jevReview: 'live', jevOptions: { apiKey: 'trusted-inert-mock-key', request: () => { forbiddenRequests++;assert.fail('packed-input-invalid-proof-model-request'); } } };
        await assert.rejects(scan({ ...forbiddenJev, expectedActionGitRevision: 'b'.repeat(40) }), error => error.code === 'GIT_PROOF_COMMIT_HASH'); proofRejections++;
        const partial = { ...proof.proof, trees: proof.proof.trees.filter(tree => tree.oid === proof.rootTreeOid) };
        await assert.rejects(scan({ ...forbiddenJev, actionGitObjectProof: partial }), error => error.code === 'GIT_PROOF_MISSING_SELECTED_TREE'); proofRejections++;
        await fs.writeFile(path.join(directory, 'local/helper.cjs'), "module.exports='changed inert import';");
        await assert.rejects(scan(forbiddenJev), error => error.code === 'GIT_PROOF_BLOB_HASH'); proofRejections++;
        await fs.writeFile(path.join(directory, 'local/helper.cjs'), action['local/helper.cjs']);
        assert.equal(forbiddenRequests, 0);
      }
      rows.push({ id: definition.id, ...(definition.largePhysical ? { largePhysicalRoot: true, largeStagedFiles: 1, largeStagedBytes: plain.sourceCoverage.largeInputFlows.stagedBytes, largeParsedFiles: 1, bundlerModulesModeled: false } : {}), passed: true, factCount: definition.roles.length, sinkRoles: definition.roles,
        lifecyclePhases: definition.phases, selectedBytesVerified: true, importedFiles: definition.imports,
        staticReportUnchanged: true, freshAuthorizationUnchanged: true, originalOnlyJev: true,
        publicSourceAndProofRedacted: true, mockedModelRequests: mockedRequests, rejectedProofsBeforeJev: proofRejections,
        actualNetworkRequests: 0, outsidePackageReadAttempts: outsideReads, installationAuthorized: false, targetCodeExecution: false });
    }
    assert.equal(outsideReads, 0); return rows;
  } finally { fs.open = originalOpen; }
}
module.exports = { runActionsInputFlowCases };
if (require.main === module) runActionsInputFlowCases({ candidate: process.argv[2], root: process.argv[3] }).then(rows => {
  process.stdout.write(JSON.stringify(rows) + '\n');
}).catch(() => { process.stderr.write('{"passed":false,"error":"packed-actions-input-flow-failed"}\n'); process.exitCode = 1; });
