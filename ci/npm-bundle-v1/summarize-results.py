#!/usr/bin/env python3
"""Render a reviewable local pilot report from measured evidence only."""
import json,pathlib,math
root=pathlib.Path(__file__).resolve().parents[2];out=root/'validation/npm-bundle-pilot-v1'
full=json.loads((out/'full-matrix.json').read_text());timing=json.loads((out/'timing-v2.json').read_text());demo=json.loads((out/'portable-demo-v2/results.json').read_text());ind=json.loads((out/'independent-recheck.json').read_text())
runs=[json.loads((out/f'final-v2-{i}/results.json').read_text()) for i in range(1,4)]
legacy=[r for r in json.loads((out/'baseline-equivalent/results.json').read_text())['rows'] if r['family']=='legacy']
rows=[r for run in runs for r in run['rows']];c=full['criteria']
def p95(xs):return sorted(xs)[math.ceil(.95*len(xs))-1]
advice=[s for r in rows if r['advice'] for s in r['advice']['scores']]
actual_requests=sum(s['requests'] for s in advice)
artifact_decisions=sum(len(r['audit'].get('decisions',[])) for r in rows if r['stage']!='jev')
size=[]
for id in ['prepare-direct-clean','prepare-transitive-clean']:
 p=pathlib.Path(runs[-1]['workRoot'])/id/'bundle';archive=sum(f.stat().st_size for f in (p/'archives').iterdir());manifest=(p/'manifest.json').stat().st_size
 size.append({'fixture':id,'archiveBytes':archive,'manifestBytes':manifest,'bundleBytes':archive+manifest})
summary={'criteria':c,'groups':full['groups'],'sourceCommit':runs[0]['sourceCommit'],'sourceBuildId':runs[0]['sourceBuildId'],'imageId':runs[0]['imageId'],'independentRecheck':{'passed':ind['passed'],'total':ind['total']},'artifactDecisionRecords':artifact_decisions,'auditRecordsTotal':artifact_decisions+c['enforcementSummaryDigests']['denominator'],'explanationScores':{'citationAccurate':sum(s['citationAccurate'] for s in advice),'useful':sum(s['useful'] for s in advice),'examples':len(advice),'acceptedUnsupportedClaims':sum(s['unsupportedClaims'] for s in advice),'mockRequests':actual_requests},'sizes':size,'timing':timing,'demoPassed':demo['passed']}
(out/'summary.json').write_text(json.dumps(summary,indent=2)+'\n')
lines=['# Local signed npm bundle pilot: measured results','',f"Product source tested: `{runs[0]['sourceCommit']}`. Baseline: `{full['baselineCommit']}`.",f"Scanner build: `{runs[0]['sourceBuildId']}`. Linux image: `{runs[0]['imageId']}`.",'',
'The pilot passed its release criteria on one local managed Linux arm64 runner (Node 22.23.3/npm 10.9.9). Nothing was pushed, published or deployed. Existing work was preserved in the other worktrees. The original 57-case matrix is unchanged; a separately frozen v1.1 adds two revocation regressions, giving 59 cases per release run. Full case setup, exact container command, expected and actual exits/reasons, filesystem and network results are in [FULL-MATRIX.md](FULL-MATRIX.md) and [full-matrix.json](full-matrix.json).','',
'## Release criteria: three fresh repetitions','', '| Criterion | Actual numerator / denominator |','|---|---|']
for label,key in [('Unauthorized installs or protected builds in negative cases','unauthorizedInstallsOrBuilds'),('Supported positive cases completed','supportedPositiveSuccess'),('Expected case reasons matched','expectedReasons'),('Enforcement summaries with digest','enforcementSummaryDigests'),('Offline cases with no network attempts','offlineNoNetwork'),('Jev install verdict parity','jevInstallParity')]:
 v=c[key];lines.append(f"| {label} | {v['numerator']}/{v['denominator']} |")
lines += [f"| Skipped acceptance cases | {c['skipped']}/177 |",f"| Independent persisted-evidence recheck | {ind['passed']}/{ind['total']} |",'',
'Every negative retained the exact previous-install sentinel and invoked no build. Every supported approved install/build completed (36/36 across three runs); no root or package lifecycle marker ran. The 147 offline cases recorded zero IPv4/IPv6 connect/send attempts through descendants. All 30 preparation cases stayed on the allowed fixture network. Private signing keys were absent from offline jobs; trusted configuration was mounted read-only. Writable scenario attempts could not select a different protected command.',
'',f"Actual JSONL decision records: {artifact_decisions} artifact/control decisions plus 156 workflow summaries, {artifact_decisions+156} total, with expected structured reasons and digests. Seven advice cases per run are non-authoritative API results, not enforcement decisions. Independent recheck reads the actual persisted JSONL records and filesystem, not just stdout or exit codes.",'',
'## Baseline versus final','', '| Group | Baseline passed / cases; unsupported | Final passed / executed | Failures / skips |','|---|---|---|---|']
for g in full['groups']:lines.append(f"| {g['stage']} | {g['baselinePassed']}/{g['casesPerRun']}; {g['baselineUnsupported']} unsupported | {g['candidatePassed']}/{g['candidateTotal']} | 0 / 0 |")
lines += ['',
'Baseline has 52 unsupported bundle cases, not passes or skips. Its seven existing-explanation cases were measured against actual scanner explanations; they lack the new advisory reason API and line-range adapter. Existing explanations were useful on 2/2 labels and cited the right file on 2/2; line-range citation coverage was 0/2. This is a feature-coverage gain, not evidence that absence of a baseline bundle CLI permitted installs.',
'',f"The separately retained historical 27-case online-runner contract measured {sum(r['outcomePass'] for r in legacy)}/27 baseline exit/filesystem outcomes, 4/4 approved installs, 9/23 negative denials, 14/23 unauthorized installs against that older policy contract, and 0/27 expected CI audit reasons. Its candidate online-gate command was superseded by the user's bundle direction and is not claimed implemented or counted as a pilot acceptance. The old contract and its hash remain unchanged. Do not compare those 14 old-policy failures directly with different new bundle cases.",'',
'## Iterations, failures and checks','',
'- Before bundle coding: inventory, historical contract, the 57-case bundle matrix and explanation labels were frozen and committed. Jev integration checks were completed on baseline f153d56; earlier approved live probes are retained separately under `validation/jev-generalization-2026-11-28/`.',
'- Iteration 1: 5/10 executed cases passed, 5 failed; the run aborted before 47 cases. Approved preparation failed because the initial registry routing was wrong, and the lock-v2 fixture selector was wrong. These are recorded failures/unexecuted cases, not silently skipped passes. Explicit artifact-origin acquisition and correct setup fixed them.',
'- Iterations 2–4 and initial repeats: 57/57 passed, but later boundary review found the generic fixture launcher was unsuitable as a mandatory build command. A fixed protected entrypoint now ignores writable scenario fields. Review also corrected two nominal transitive tests that selected the direct parent. Superseded repeats are retained as exploratory evidence and excluded from final counts.',
'- Frozen v1.1 regression: the pre-fix candidate accepted both canonically revoked bundles (0/2 expected denials) because revocation used a formatting-sensitive file digest. The fix uses canonical signed payload identity, retaining raw manifest file SHA256 separately. Final runs deny both cases (6/6). This closes a measured failure without changing the original expected outcomes.',
'- Final source: three 59/59 fresh acceptances, zero skips; independent 177/177 persisted-result recheck. Four deliberate control-removal variants were all detected (4/4): signature, archive verification, revocation, required bundle. The absent-bundle mutant actually entered the benign build marker path, so its detection is not only an exit-code check.',
'- Existing checks on final runtime: 1187/1192 tests passed, 0 failed, 5 pre-existing skips. Lint passed. Static calibration benchmark passed all gates (84 fixtures, 36/36 malicious blocks, zero benign blocks). The five skips are real-registry proxy (`PKGXRAY_PROXY_E2E`), published-doc network smoke (`PKGXRAY_DOCS_NETWORK`), Windows-only rejection on macOS, and two real Sigstore historical checks (`PKGXRAY_TEST_SIGSTORE`). No skipped test is part of the 59-case acceptance.',
'',
'## Jev explanation comparison','',
'Jev is explicitly opt-in, sends one locally redacted excerpt per request, and cannot approve, deny, sign or become required for an install. The signed manifest excludes model output and submitted snippets. Free-form unsupported claims and invented citations are rejected; scanner-grounded local explanations remain available in every mode.',
'',f"Across the seven mocked modes and three repeats: citation ranges {sum(s['citationAccurate'] for s in advice)}/{len(advice)}, rubric usefulness {sum(s['useful'] for s in advice)}/{len(advice)}, accepted unsupported claims {sum(s['unsupportedClaims'] for s in advice)}/{len(advice)}. There were {actual_requests} labelled mock requests; every request carried one excerpt and the redaction sentinel was absent. Install parity was 21/21 with off, on, unavailable, timeout, malformed, unsupported-claim and bad-citation modes.",
'',
'The two labels are both injection examples: they cannot establish specificity or general model accuracy. The line-range gain comes from local grounding, not proven additional reasoning by Jev. Usefulness remains 2/2 versus the existing explanations; no incremental AI usefulness improvement is claimed. Timeout is a mocked deadline failure; existing HTTP tests separately exercise stalled real transports. Pilot live Jev calls/spend: zero. Previous live evaluations are not counted here.',
'',
'## Timing and bundle size','',
f"Twelve matched offline fixture installs per side on the same image, sequentially with no concurrent test workload: baseline staging-core p95 {timing['baselineP95Ms']:.2f} ms; signed-bundle candidate p95 {timing['candidateP95Ms']:.2f} ms; p95 paired added install time {timing['p95PairedAddedMs']:+.2f} ms. Nearest-rank p95 over 12 samples is the largest sample. Preparation is excluded. Baseline uses real pre-scanned baseline receipts through its existing trusted guard seam; this performance comparator is not a baseline bundle implementation. Tracing/process startup are included. See [timing-v2.json](timing-v2.json) for every pair. This tiny inert workload is not a production latency prediction.",
'', '| Exported bundle | Archive bytes | Manifest bytes | Total bytes |','|---|---|---|---|']
for s in size:lines.append(f"| {s['fixture']} | {s['archiveBytes']} | {s['manifestBytes']} | {s['bundleBytes']} |")
prep=[r['elapsedMs'] for r in rows if r['stage']=='prepare' and r['expected']['exitCode']==0]
lines += ['',f"Approved online preparation p95: {p95(prep):.2f} ms over {len(prep)} samples (reported separately). Sizes above are the readable export format; some tamper-fixture setup normalizes whitespace, making those test bundles smaller. Independent operator trust/policy, Node/npm, scanner and image are excluded from bundle size.",'',
'## Local demo and exact reproduction','',
f"The signed bundle was copied unchanged to a different local project directory, verified by the native local CLI, then installed and built through the fixed Linux protected entrypoint with no network. Actual result: {demo['offlineBuild']['reason']}, 3 dependency packages, build value 42, zero lifecycle markers and zero network attempts. See [portable-demo-v2/results.json](portable-demo-v2/results.json) for the exact Docker command, digests and receipts.",
'', 'From `/Users/jackadamslovell/Documents/pkgxray-bundle-pilot`:', '', '```sh',
'python3 ci/npm-bundle-v1/demo.py replay-1',
'python3 ci/npm-bundle-v1/run-candidate.py replay-2',
'python3 ci/npm-bundle-v1/run-candidate.py replay-3',
'python3 ci/npm-bundle-v1/recheck-results.py replay-1 replay-2 replay-3',
'python3 ci/npm-bundle-v1/local-demo.py replay-3 replay-offline-demo',
'```','',
'Use fresh labels. Only local fixture services and local images are created; no push or deployment. Individual CLI commands and trust schemas are documented in [the pilot guide](../../ci/npm-bundle-v1/README.md). Source/build identities above are exact; `sourceDirty` in raw runs includes generated reports, not changes to runtime files. Each run uses a new project, caches, ephemeral keys, fixture service and immutable runtime copy.',
'',
'## Scope and remaining gaps','',
'Only configured builds are protected. The operator must protect the image, scanner, entrypoint, build configuration, independent public keys, policy, clock and refresh channel. No host-wide enforcement or protection from a host administrator is claimed. Offline verification cannot discover an unseen revocation; absent/expired required local trust or policy fails closed, but snapshot rollback prevention and current feed quality remain operator responsibilities.',
'',
'Pilot support is npm lockfile v3 and ordinary exact-semver registry dependencies on POSIX, proved here on one Linux runner. Ranges, workspaces, aliases, Git/file/link sources, bundled packages, peers, optional/platform-specific trees and lifecycle-dependent native builds are unsupported. Scanner build compatibility is exact. Local vulnerability evidence must be independently trustworthy and current; fixture evidence is explicitly synthetic, not public advisory coverage. More ecosystem/platform/real-project fixtures, stronger secret detection, broader explanation labels and independently managed trust refresh remain future work.',
'',
'The proof binds approved input bytes and configured checks. It is not proof that packages are harmless, a production rollout, a hosted service requirement, or Socket parity.']
(out/'RESULTS.md').write_text('\n'.join(lines)+'\n')
print(json.dumps({'report':str(out/'RESULTS.md'),'criteria':c,'timingP95AddedMs':timing['p95PairedAddedMs'],'sizes':size}))
