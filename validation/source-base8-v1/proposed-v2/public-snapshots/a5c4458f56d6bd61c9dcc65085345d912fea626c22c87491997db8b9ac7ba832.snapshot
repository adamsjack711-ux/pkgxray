import path from 'node:path';
import crypto from 'node:crypto';

export function validateRequiredChecks(checks, suite, stage) {
  const common=['network','lifecycle','build','filesystem','runtime','exactLockedFetchOnly'];
  const decision=['audit','decisionDigests','artifactReasons','redaction'];
  if(!['legacy','peers'].includes(suite))throw Error('Unknown independent check suite');
  const required=[...common,...(stage==='jev'?['advice']:decision),...(suite==='peers'?['completeArtifactDecisions','authorizationCount','preflightNoFetch']:[])];
  if(!checks||typeof checks!=='object'||required.some(k=>!Object.hasOwn(checks,k)||checks[k]!==true)||Object.values(checks).some(v=>v!==true)) {
    throw Error('Independent evidence omits or fails a mandatory check');
  }
  return true;
}

export function validateCleanRuns(reports) {
  const roots = new Set(), digests = new Set();
  for (const r of reports) {
    const digest = crypto.createHash('sha256').update(r.bytes).digest('hex');
    if (typeof r.workRoot !== 'string' || !path.isAbsolute(r.workRoot) ||
        !path.basename(r.workRoot).startsWith(r.label + '-') || roots.has(r.workRoot) || digests.has(digest)) {
      throw Error('Clean repeats require distinct retained run workspaces and report bytes');
    }
    roots.add(r.workRoot);digests.add(digest);
  }
  return true;
}

// Independent checks authorize only the exact report bytes they inspected.
// This is provenance consistency, not protection against a dishonest maintainer.
export function validateSourceBindings(check, reports, build) {
  const expected = new Map(reports.map(r => [path.resolve(r.file), r]));
  const snapshots = check.sourceSnapshots;
  if (expected.size !== reports.length || !Array.isArray(snapshots) || snapshots.length !== expected.size) {
    throw Error('Independent source binding set incomplete');
  }
  const seen = new Set();
  for (const binding of snapshots) {
    if (!binding || typeof binding.report !== 'string' || !path.isAbsolute(binding.report)) {
      throw Error('Independent source binding path invalid');
    }
    const file = path.resolve(binding.report), report = expected.get(file);
    if (!report || seen.has(file) || binding.passed !== true || binding.sourceBuildId !== build || report.sourceBuildId !== build) {
      throw Error('Independent source binding identity mismatch');
    }
    const digest = crypto.createHash('sha256').update(report.bytes).digest('hex');
    if (binding.reportSha256 !== digest) throw Error('Independent source report bytes changed after recheck');
    seen.add(file);
  }
  return true;
}
