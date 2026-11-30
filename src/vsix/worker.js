'use strict';
require('./offline').denyExternalEffects();
const { parentPort, workerData } = require('node:worker_threads');
const { auditEvidence, normalizeEvidence, decideVerdict, gradeEvidence, computeRiskBands } = require('../../src/auditor');
const { packageName, sourceFiles, scriptTextFiles = [] } = workerData;
const report = auditEvidence({ packageName, sourceFiles });
if (scriptTextFiles.length) {
  // Isolate non-JS scripts from npm metadata/runtime references and its
  // JavaScript-shaped behavior heuristics. Real paths and bytes stay intact.
  const scripts = auditEvidence({ packageName, sourceFiles: scriptTextFiles, ecosystem: 'VSIX-script-text' });
  const findings = report.findings.concat(scripts.findings.filter(f => !['missing-package-json', 'missing-metadata', 'missing-evidence'].includes(f.category)));
  findings.push({ severity: 'medium', category: 'unsupported-behavior', file: scriptTextFiles[0].path,
    snippet: `${scriptTextFiles.length} selected non-JavaScript script text file(s) inspected without execution`,
    rationale: 'Only neutral text/comment checks and existing narrow Python source signals apply. Shell, Ruby, PowerShell and complete Python runtime behavior, imports and invoked tools are not modeled.' });
  const evidence = normalizeEvidence({ packageName, sourceFiles: sourceFiles.concat(scriptTextFiles) });
  const verdict = report.verdict === 'block' || scripts.verdict === 'block' ? 'block' : decideVerdict(findings, evidence);
  const grading = gradeEvidence(findings, evidence);
  Object.assign(report, { findings, verdict, grade: grading.grade, score: grading.score, parameters: grading.parameters,
    riskBands: computeRiskBands(findings), summary: `Selected static text checks returned ${verdict}; script runtime behavior remains unmodeled.` });
}
parentPort.postMessage(report);
