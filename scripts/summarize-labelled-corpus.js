#!/usr/bin/env node
'use strict';
// Metadata-only audit of pre-registered source evaluations. Never acquires,
// imports, builds, executes or uploads a sample. Per-case records stay private.
const fs = require('node:fs/promises'), path = require('node:path'), crypto = require('node:crypto');
const { readStable } = require('./cargo-private-capture');
const MAX_BYTES = 1024 * 1024, MAX_CASES = 128;
const hash = value => crypto.createHash('sha256').update(value).digest('hex');
const hex = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const id = value => typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/.test(value);
function fail(code) { const error = new Error(code); error.corpusCode = code; throw error; }
function object(value, keys) {
  if (!value || typeof value !== 'object' || Array.isArray(value) || Object.keys(value).some(key => !keys.includes(key))) fail('invalid-metadata-shape');
}
function identity(value) {
  object(value, ['kind', 'repository', 'revision', 'name', 'version', 'archiveSha256']);
  if (value.kind === 'git') {
    if (Object.keys(value).some(key => !['kind', 'repository', 'revision'].includes(key)) || typeof value.repository !== 'string' || !/^[A-Za-z0-9_.-]{1,100}\/[A-Za-z0-9_.-]{1,100}$/.test(value.repository || '') || !(value.revision === null || typeof value.revision === 'string' && /^[a-f0-9]{40}$/.test(value.revision))) fail('invalid-origin-identity');
  } else if (value.kind === 'crate') {
    if (Object.hasOwn(value, 'revision') || Object.hasOwn(value, 'repository') || typeof value.name !== 'string' || !/^[a-z0-9][a-z0-9_-]{0,63}$/.test(value.name) || !(value.version === null || typeof value.version === 'string' && /^\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?$/.test(value.version) && value.version.length <= 128) || !(value.archiveSha256 === null || hex(value.archiveSha256))) fail('invalid-origin-identity');
  } else fail('invalid-origin-identity');
  return value;
}
function validateSelection(value) {
  object(value, ['schemaVersion', 'cohortId', 'registrationSha256', 'cases']);
  if (value.schemaVersion !== 1 || !id(value.cohortId) || !Array.isArray(value.cases) || !value.cases.length || value.cases.length > MAX_CASES) fail('invalid-selection');
  if (value.registrationSha256 !== undefined && !hex(value.registrationSha256)) fail('invalid-registration-pin');
  const ids = new Set(), families = new Map(), origins = new Map();
  for (const row of value.cases) {
    object(row, ['id', 'surface', 'familyId', 'partition', 'label', 'labelScope', 'exposure', 'primaryEvidenceSha256', 'sourceIdentity']);
    if (!id(row.id) || ids.has(row.id) || !id(row.familyId) || !['actions', 'rust-go'].includes(row.surface) || !['development', 'reserved', 'control'].includes(row.partition) || !['malicious', 'unresolved', 'unlabelled'].includes(row.label) || !['direct-source', 'dependency-carrier', 'metadata-only', 'unresolved', 'unlabelled-control'].includes(row.labelScope) || !['previously-observed', 'metadata-only'].includes(row.exposure) || !hex(row.primaryEvidenceSha256)) fail('invalid-selection-case');
    if ((row.partition === 'control') !== (row.label === 'unlabelled') || (row.label === 'unlabelled') !== (row.labelScope === 'unlabelled-control') || row.partition === 'reserved' && row.exposure !== 'metadata-only') fail('invalid-case-role');
    if (families.has(row.familyId) && families.get(row.familyId) !== row.partition) fail('family-crosses-partitions');
    identity(row.sourceIdentity);
    if ((row.surface === 'actions') !== (row.sourceIdentity.kind === 'git')) fail('surface-origin-conflict');
    const completeOrigin = row.sourceIdentity.kind === 'git' ? row.sourceIdentity.revision : row.sourceIdentity.archiveSha256;
    if (completeOrigin && origins.has(completeOrigin) && origins.get(completeOrigin) !== row.partition) fail('origin-crosses-partitions');
    if (completeOrigin) origins.set(completeOrigin, row.partition);
    families.set(row.familyId, row.partition); ids.add(row.id);
  }
  return value;
}
function validateAcquisitions(value, selection, selectionSha256) {
  object(value, ['schemaVersion', 'selectionSha256', 'cases']);
  if (value.schemaVersion !== 1 || value.selectionSha256 !== selectionSha256 || !Array.isArray(value.cases) || value.cases.length !== selection.cases.length) fail('acquisition-selection-mismatch');
  const result = new Map(), snapshots = new Map();
  for (const row of value.cases) {
    object(row, ['id', 'status', 'reason', 'sourceIdentity', 'snapshotSha256', 'verificationReceiptSha256']);
    const expected = selection.cases.find(item => item.id === row.id);
    if (!expected || result.has(row.id) || !['available', 'unavailable', 'unverified', 'pending', 'sealed'].includes(row.status) || !['none', 'source-unavailable', 'version-unresolved', 'original-byte-identity-unverified', 'label-unresolved', 'metadata-unresolved', 'reserved-not-acquired', 'reserved-sealed'].includes(row.reason) || !hex(row.verificationReceiptSha256)) fail('invalid-acquisition-case');
    identity(row.sourceIdentity);
    if (JSON.stringify(identityKey(expected.sourceIdentity)) !== JSON.stringify(identityKey(row.sourceIdentity))) fail('origin-substitution');
    if (row.status === 'available') {
      const origin = row.sourceIdentity;
      if (row.reason !== 'none' || !hex(row.snapshotSha256) || expected.label === 'unresolved' || expected.labelScope === 'metadata-only' || origin.kind === 'git' && !origin.revision || origin.kind === 'crate' && (!origin.version || !origin.archiveSha256)) fail('unattested-available-source');
    } else if (row.reason === 'none' || row.snapshotSha256 !== undefined) fail('invalid-unavailable-source');
    if (row.status === 'sealed' && (expected.partition !== 'reserved' || row.reason !== 'reserved-sealed')) fail('invalid-sealed-source');
    if (row.snapshotSha256 && snapshots.has(row.snapshotSha256) && snapshots.get(row.snapshotSha256) !== expected.partition) fail('snapshot-crosses-partitions');
    if (row.snapshotSha256) snapshots.set(row.snapshotSha256, expected.partition);
    result.set(row.id, row);
  }
  return result;
}
function identityKey(value) {
  return value.kind === 'git' ? [value.kind, value.repository, value.revision] : [value.kind, value.name, value.version, value.archiveSha256];
}
function validateRun(value, selectionSha256, report) {
  object(value, ['schemaVersion', 'kind', 'selectionSha256', 'sourceRevision', 'scannerBuildId', 'frozenAt', 'sourceClean', 'provenanceReceiptSha256']);
  if (value.schemaVersion !== 1 || !['development-baseline', 'candidate-freeze'].includes(value.kind) || value.selectionSha256 !== selectionSha256 || typeof value.sourceRevision !== 'string' || !/^[a-f0-9]{40}$/.test(value.sourceRevision) || !hex(value.scannerBuildId) || !hex(value.provenanceReceiptSha256) || value.sourceClean !== true || typeof value.frozenAt !== 'string' || !Number.isFinite(Date.parse(value.frozenAt))) fail('invalid-run-contract');
  if (!report || report.mode !== 'offline-snapshot-scan' || report.sourceContentReturned !== false || report.packageCodeExecuted !== false || report.networkRequested !== false || report.jevRequested !== false || report.artifactVerificationRequested !== false || !Array.isArray(report.rows) || report.scannerBuildId !== value.scannerBuildId || !(report.sourceRevision === null || report.sourceRevision === value.sourceRevision) || typeof report.startedAt !== 'string' || !Number.isFinite(Date.parse(report.startedAt)) || Date.parse(report.startedAt) < Date.parse(value.frozenAt)) fail('baseline-contract-mismatch');
}
function summarize(selection, acquisitions, report, contract, pins) {
  validateSelection(selection);
  if (!hex(pins.selectionSha256) || !hex(pins.acquisitionSha256)) fail('selection-pin-required');
  const acquired = validateAcquisitions(acquisitions, selection, pins.selectionSha256);
  if (report !== null || contract !== null) {
    if (!hex(pins.baselineSha256) || !hex(pins.runContractSha256)) fail('evaluation-pins-required');
    validateRun(contract, selection.registrationSha256 || pins.selectionSha256, report);
  }
  const results = new Map();
  for (const row of report?.rows || []) {
    const selected = selection.cases.find(item => item.id === row.id), source = acquired.get(row.id);
    if (row.sourceIdentity?.revision && row.sourceIdentity.revision !== source?.sourceIdentity.revision || row.sourceIdentity?.originSha256 && source?.sourceIdentity.kind === 'crate' && row.sourceIdentity.originSha256 !== source.sourceIdentity.archiveSha256) fail('baseline-origin-conflict');
    if (!selected || results.has(row.id) || source.status !== 'available' || selected.surface !== row.surface || selected.label !== row.expectedLabel || row.expectedSourceSha256 !== source.snapshotSha256) fail('unexpected-baseline-case');
    if (selected.partition === 'reserved' && contract.kind !== 'candidate-freeze') fail('reserved-result-before-candidate-freeze');
    if (!['scanned', 'error', 'not-run'].includes(row.status)) fail('invalid-baseline-outcome');
    if (row.status === 'scanned' && (row.pinStatus !== 'matched' || row.observedSourceSha256 !== source.snapshotSha256 || !['safe', 'review', 'block'].includes(row.verdict))) fail('unbound-scanned-source');
    results.set(row.id, row);
  }
  const privateRows = selection.cases.map(selected => {
    const source = acquired.get(selected.id), result = results.get(selected.id);
    const base = { id: selected.id, surface: selected.surface, familyId: selected.familyId, partition: selected.partition, label: selected.label, labelScope: selected.labelScope, acquisitionStatus: source.status };
    if (!result) return { ...base, status: 'not-run', reason: source.status !== 'available' ? source.reason : selected.partition === 'reserved' ? 'reserved' : 'outside-evaluation-phase' };
    return { ...base, status: result.status, ...(result.status === 'scanned' ? { verdict: result.verdict, sourceCoverageComplete: result.coverage?.complete === true, installationAuthorized: typeof result.installationAuthorized === 'boolean' ? result.installationAuthorized : null, coverageCounters: Object.fromEntries(['scannedFiles', 'skippedFiles', 'truncatedFiles', 'limitationCount'].map(key => [key, Number.isSafeInteger(result.coverage?.[key]) && result.coverage[key] >= 0 ? result.coverage[key] : null])) } : { reason: 'scanner-incomplete' }) };
  });
  const sumCoverage = (rows, key) => { let total = 0; for (const row of rows) if (row.status === 'scanned') { const value = row.coverageCounters[key]; if (value === null || !Number.isSafeInteger(total + value)) return null; total += value; } return total; };
  const tally = rows => ({ selected: rows.length, scanned: rows.filter(row => row.status === 'scanned').length, errors: rows.filter(row => row.status === 'error').length, notRun: rows.filter(row => row.status === 'not-run').length,
    verdicts: Object.fromEntries(['safe', 'review', 'block'].map(value => [value, rows.filter(row => row.status === 'scanned' && row.verdict === value).length])),
    coverageIncomplete: rows.filter(row => row.status === 'scanned' && !row.sourceCoverageComplete).length, authorizationViolations: rows.filter(row => row.installationAuthorized === true).length, authorizationStateUnknown: rows.filter(row => row.status === 'scanned' && row.installationAuthorized === null).length,
    coverageCounters: Object.fromEntries(['scannedFiles', 'skippedFiles', 'truncatedFiles', 'limitationCount'].map(key => [key, sumCoverage(rows, key)])) });
  const publicReport = { schemaVersion: 1, cohortId: selection.cohortId, selectionSha256: pins.selectionSha256, acquisitionSha256: pins.acquisitionSha256, baselineSha256: pins.baselineSha256, runContractSha256: pins.runContractSha256,
    sourceRevision: contract?.sourceRevision || null, scannerBuildId: contract?.scannerBuildId || null, rawReportSourceRevision: report?.sourceRevision || null, provenanceSource: !report ? 'no-scanner-run' : report.sourceRevision === null ? 'separately-pinned-preflight' : 'scanner-report-and-pinned-contract', registrationSha256: selection.registrationSha256 || pins.selectionSha256,
    phase: contract?.kind || 'acquisition-status-only', provenanceReverifiedBySummarizer: false, independentHoldoutClaimed: false, sourceLabelsReverifiedBySummarizer: false, summary: tally(privateRows), familyCount: new Set(privateRows.map(row => row.familyId)).size,
    bySurface: Object.fromEntries(['actions', 'rust-go'].map(value => [value, tally(privateRows.filter(row => row.surface === value))])),
    byPartition: Object.fromEntries(['development', 'reserved', 'control'].map(value => [value, tally(privateRows.filter(row => row.partition === value))])),
    byLabelScope: Object.fromEntries(['direct-source', 'dependency-carrier', 'metadata-only', 'unresolved', 'unlabelled-control'].map(value => [value, tally(privateRows.filter(row => row.labelScope === value))])),
    acquisitionCounts: Object.fromEntries(['available', 'sealed', 'unavailable', 'unverified', 'pending'].map(value => [value, [...acquired.values()].filter(row => row.status === value).length])),
    accuracyMetrics: null, limitations: ['REVIEW is not a malicious BLOCK.', 'Dependency carriers and metadata-only cases do not establish malicious-body detection.', 'Unlabelled controls do not establish a benign false-positive rate.', 'Label/origin attestations come from separately pinned acquisition and primary-evidence receipts.', 'This metadata-only tool neither executes scans nor certifies blinded holdout independence.'] };
  return { publicReport, privateRows };
}
async function readPinned(file, expected) {
  if (!hex(expected)) fail('external-metadata-pin-required');
  let bytes; try { bytes = await readStable(path.resolve(file), MAX_BYTES, null, true); } catch { fail('private-metadata-read-failed'); }
  if (hash(bytes) !== expected) fail('metadata-pin-mismatch');
  try { return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)); } catch { fail('invalid-metadata-json'); }
}
function parseArgs(argv) {
  const result = {}, names = { '--selection': 'selection', '--selection-sha256': 'selectionSha256', '--acquisitions': 'acquisitions', '--acquisitions-sha256': 'acquisitionSha256', '--baseline': 'baseline', '--baseline-sha256': 'baselineSha256', '--run-contract': 'runContract', '--run-contract-sha256': 'runContractSha256', '--output': 'output', '--private-output': 'privateOutput' };
  for (let i = 0; i < argv.length; i++) {
    const key = names[argv[i]]; if (!key || result[key] !== undefined || !argv[i + 1] || argv[i + 1].startsWith('--')) fail('invalid-arguments'); result[key] = argv[++i];
  }
  for (const key of ['selection', 'selectionSha256', 'acquisitions', 'acquisitionSha256']) if (!result[key]) fail('required-metadata-missing');
  const evaluation = ['baseline', 'baselineSha256', 'runContract', 'runContractSha256'].filter(key => result[key]);
  if (evaluation.length && evaluation.length !== 4) fail('evaluation-inputs-incomplete');
  return result;
}
async function main(argv) {
  const options = parseArgs(argv);
  let privateTarget;
  if (options.privateOutput) {
    privateTarget = path.resolve(options.privateOutput);
    const parent = path.dirname(privateTarget), stat = await fs.lstat(parent), relative = path.relative(path.resolve(__dirname, '..'), privateTarget);
    if (!stat.isDirectory() || (stat.mode & 0o777) !== 0o700 || process.getuid && stat.uid !== process.getuid() || await fs.realpath(parent) !== parent || relative === '' || !relative.startsWith(`..${path.sep}`) && relative !== '..' && !path.isAbsolute(relative)) fail('private-output-directory-required');
    if (options.output && path.join(await fs.realpath(path.dirname(path.resolve(options.output))), path.basename(options.output)) === privateTarget) fail('public-private-output-collision');
  }
  const selection = await readPinned(options.selection, options.selectionSha256), acquisitions = await readPinned(options.acquisitions, options.acquisitionSha256), baseline = options.baseline ? await readPinned(options.baseline, options.baselineSha256) : null, contract = options.runContract ? await readPinned(options.runContract, options.runContractSha256) : null;
  const result = summarize(selection, acquisitions, baseline, contract, options);
  result.publicReport.summarizerSha256 = hash(await readStable(__filename, MAX_BYTES, null, false));
  if (privateTarget) await fs.writeFile(privateTarget, JSON.stringify(result, null, 2) + '\n', { flag: 'wx', mode: 0o600 });
  const text = JSON.stringify(result.publicReport, null, 2) + '\n';
  if (options.output) await fs.writeFile(path.resolve(options.output), text, { flag: 'wx', mode: 0o600 }); else process.stdout.write(text);
}
module.exports = { validateSelection, validateAcquisitions, validateRun, summarize, readPinned, parseArgs, MAX_BYTES };
if (require.main === module) main(process.argv.slice(2)).catch(error => { process.stderr.write(JSON.stringify({ error: error.corpusCode || 'metadata-summary-failed' }) + '\n'); process.exitCode = 1; });
