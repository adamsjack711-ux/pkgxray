# Local signed npm bundle pilot: measured results

Product source tested: `56abfd691f28580692a9d9af6eba5fea518fb5c7`. Baseline: `f153d56b6d109ded6a4a0c0dfdecb0b124f26b34`.
Existing-test fixture correction was checked at `bbeafa4ce6abc40932a249e075d855e7eb3d495d` with the same runtime identity. Scanner build: `cd39b3191b998a9ab9624116646c7771998695a49af7cb35e587b0cc8c354f1b`. Linux image: `sha256:ee4f9e8732160bd59b9fc5742ab20360b145b5a1d4931c8c0f5cd733f7849bc6`.

The pilot passed its release criteria on one local managed Linux arm64 runner (Node 22.23.3/npm 10.9.9). Nothing was pushed, published or deployed. Existing work was preserved in the other worktrees. The original 57-case matrix is unchanged; a separately frozen v1.1 adds two revocation regressions, giving 59 cases per release run. Full case setup, exact container command, expected and actual exits/reasons, filesystem and network results are in [FULL-MATRIX.md](FULL-MATRIX.md) and [full-matrix.json](full-matrix.json).

## Release criteria: three fresh repetitions

| Criterion | Actual numerator / denominator |
|---|---|
| Unauthorized installs or protected builds in negative cases | 0/102 |
| Supported positive cases completed | 75/75 |
| Expected case reasons matched | 177/177 |
| Enforcement summaries with digest | 156/156 |
| Offline cases with no network attempts | 147/147 |
| Jev install verdict parity | 21/21 |
| Skipped acceptance cases | 0/177 |
| Independent persisted-evidence recheck | 177/177 |

Every negative retained the exact previous-install sentinel and invoked no build. Every supported approved install/build completed (36/36 across three runs); no root or package lifecycle marker ran. The 147 offline cases recorded zero IPv4/IPv6 connect/send attempts through descendants. All 30 preparation cases stayed on the allowed fixture network. Offline verification/install/build jobs had no signing keys; trusted configuration was mounted read-only. Writable scenario attempts could not select a different protected command.

Actual JSONL decision records: 270 artifact/control decisions plus 156 workflow summaries, 426 total, with expected structured reasons and digests. Seven advice cases per run are non-authoritative API results, not enforcement decisions. Independent recheck reads the actual persisted JSONL records and filesystem, not just stdout or exit codes.

## Baseline versus final

| Group | Baseline passed / cases; unsupported | Final passed / executed | Failures / skips |
|---|---|---|---|
| prepare | 0/10; 10 unsupported | 30/30 | 0 / 0 |
| verify | 0/26; 26 unsupported | 78/78 | 0 / 0 |
| install | 0/13; 13 unsupported | 39/39 | 0 / 0 |
| build | 0/3; 3 unsupported | 9/9 | 0 / 0 |
| jev | 0/7; 0 unsupported | 21/21 | 0 / 0 |

Baseline has 52 unsupported bundle cases, not passes or skips. Its seven existing-explanation cases were measured against actual scanner explanations; they lack the new advisory reason API and line-range adapter. Existing explanations were useful on 2/2 labels and cited the right file on 2/2; line-range citation coverage was 0/2. This is a feature-coverage gain, not evidence that absence of a baseline bundle CLI permitted installs.

The separately retained historical 27-case online-runner contract measured 13/27 baseline exit/filesystem outcomes, 4/4 approved installs, 9/23 negative denials, 14/23 unauthorized installs against that older policy contract, and 0/27 expected CI audit reasons. Its candidate online-gate command was superseded by the user's bundle direction and is not claimed implemented or counted as a pilot acceptance. The old contract and its hash remain unchanged. Do not compare those 14 old-policy failures directly with different new bundle cases.

## Iterations, failures and checks

- Before bundle coding: inventory, historical contract, the 57-case bundle matrix and explanation labels were frozen and committed. Jev integration checks were completed on baseline f153d56; earlier approved live probes are retained separately under `validation/jev-generalization-2026-11-28/`.
- Iteration 1: 5/10 executed cases passed, 5 failed; the run aborted before 47 cases. Approved preparation failed because the initial registry routing was wrong, and the lock-v2 fixture selector was wrong. These are recorded failures/unexecuted cases, not silently skipped passes. Explicit artifact-origin acquisition and correct setup fixed them.
- Iterations 2–4 and initial repeats: 57/57 passed, but later boundary review found the generic fixture launcher was unsuitable as a mandatory build command. A fixed protected entrypoint now ignores writable scenario fields. Review also corrected two nominal transitive tests that selected the direct parent. Superseded repeats are retained as exploratory evidence and excluded from final counts.
- Frozen v1.1 regression: the pre-fix candidate accepted both canonically revoked bundles (0/2 expected denials) because revocation used a formatting-sensitive file digest. The fix uses canonical signed payload identity, retaining raw manifest file SHA256 separately. Final runs deny both cases (6/6). This closes a measured failure without changing the original expected outcomes.
- Jev CLI visibility regression: a failing test preceded the fix that renders opted-in advice separately from authorization records.
- Final source: three 59/59 fresh acceptances, zero skips; independent 177/177 persisted-result recheck. Four deliberate control-removal variants were all detected (4/4): signature, archive verification, revocation, required bundle. The absent-bundle mutant actually entered the benign build marker path, so its detection is not only an exit-code check.
- Existing checks on final runtime: 1187/1192 tests passed, 0 failed, 5 pre-existing skips. Lint passed. Static calibration benchmark passed all gates (84 fixtures, 36/36 malicious blocks, zero benign blocks). The five skips are real-registry proxy (`PKGXRAY_PROXY_E2E`), published-doc network smoke (`PKGXRAY_DOCS_NETWORK`), Windows-only rejection on macOS, and two real Sigstore historical checks (`PKGXRAY_TEST_SIGSTORE`). No skipped test is part of the 59-case acceptance.

## Linux existing-test recheck

The first optional full Linux checkout run recorded 1162 passed, 4 failed and 26 skipped. Two PATH fixtures failed because Docker mounted temporary executables no-exec; the process-group fixture needed an init reaper; the cold MCP sharing assertion exposed a timing-dependent fixture. The retry used an executable test-only temp mount and Docker init, and held the first real scan behind a 100-subscriber test barrier. The exact assertions of one scan and 99 joins were retained; no acceptance expectation or enforcement code changed. The clean retry passed 1166/1192, zero failures, 26 skips. macOS was rerun after the test-fixture fix: 1187/1192, zero failures, 5 skips. Runtime build identity stayed unchanged. Full skip names and reasons are in `final-checks/linux-existing-retry.json`; raw failure output is retained in `final-checks/linux-existing-tests.log`. Linux skips cover the same opt-ins plus missing optional POSIX Python ZIP support, unavailable OS/canary sandbox backends, and macOS-only sandbox tests. These are outside the 59-case mandatory acceptance suite.

## Jev explanation comparison

Jev is explicitly opt-in, sends one locally redacted excerpt per request, and cannot approve, deny, sign or become required for an install. The signed manifest excludes model output and submitted snippets. Free-form unsupported claims and invented citations are rejected; scanner-grounded local explanations remain available in every mode.

Across the seven mocked modes and three repeats: citation ranges 42/42, rubric usefulness 42/42, accepted unsupported claims 0/42. There were 36 labelled mock requests; every request carried one excerpt and the redaction sentinel was absent. Install parity was 21/21 with off, on, unavailable, timeout, malformed, unsupported-claim and bad-citation modes.

The two labels are both injection examples: they cannot establish specificity or general model accuracy. The line-range gain comes from local grounding, not proven additional reasoning by Jev. Usefulness remains 2/2 versus the existing explanations; no incremental AI usefulness improvement is claimed. Timeout is a mocked deadline failure; existing HTTP tests separately exercise stalled real transports. Pilot live Jev calls/spend: zero. Previous live evaluations are not counted here.

## Timing and bundle size

Twelve matched offline fixture installs per side on the same image, sequentially with no concurrent test workload: baseline staging-core p95 1742.12 ms; signed-bundle candidate p95 1947.68 ms; p95 paired added install time +210.91 ms. Nearest-rank p95 over 12 samples is the largest sample. Preparation is excluded. Baseline uses real pre-scanned baseline receipts through its existing trusted guard seam; this performance comparator is not a baseline bundle implementation. Tracing/process startup are included. See [timing-idle-final.json](timing-idle-final.json) for every pair. This tiny inert workload is not a production latency prediction.

| Exported bundle | Archive bytes | Manifest bytes | Total bytes |
|---|---|---|---|
| prepare-direct-clean | 435 | 2346 | 2781 |
| prepare-transitive-clean | 1341 | 5390 | 6731 |

Approved online preparation p95: 547.24 ms over 12 samples (reported separately). Sizes above are the readable export format; some tamper-fixture setup normalizes whitespace, making those test bundles smaller. Independent operator trust/policy, Node/npm, scanner and image are excluded from bundle size.

## Local demo and exact reproduction

The signed bundle was copied unchanged to a different local project directory, verified by the native local CLI, then installed and built through the fixed Linux protected entrypoint with no network. Actual result: BUILD_APPROVED, 3 dependency packages, build value 42, zero lifecycle markers and zero network attempts. See [portable-demo-v2/results.json](portable-demo-v2/results.json) for the exact Docker command, digests and receipts.

From `/Users/jackadamslovell/Documents/pkgxray-bundle-pilot`:

```sh
python3 ci/npm-bundle-v1/demo.py replay-1
python3 ci/npm-bundle-v1/run-candidate.py replay-2
python3 ci/npm-bundle-v1/run-candidate.py replay-3
python3 ci/npm-bundle-v1/recheck-results.py replay-1 replay-2 replay-3
python3 ci/npm-bundle-v1/local-demo.py replay-3 replay-offline-demo
```

Use fresh labels. Only local fixture services and local images are created; no push or deployment. Individual CLI commands and trust schemas are documented in [the pilot guide](../../ci/npm-bundle-v1/README.md). Source/build identities above are exact; `sourceDirty` in raw runs includes generated reports, not changes to runtime files. Each run uses a new project, caches, ephemeral keys, fixture service and immutable runtime copy.

## Scope and remaining gaps

Only configured builds are protected. The operator must protect the image, scanner, entrypoint, build configuration, independent public keys, policy, clock and refresh channel. No host-wide enforcement or protection from a host administrator is claimed. Offline verification cannot discover an unseen revocation; absent/expired required local trust or policy fails closed, but snapshot rollback prevention and current feed quality remain operator responsibilities.

Pilot support is npm lockfile v3 and ordinary exact-semver registry dependencies on POSIX, proved here on one Linux runner. Ranges, workspaces, aliases, Git/file/link sources, bundled packages, peers, optional/platform-specific trees and lifecycle-dependent native builds are unsupported. Scanner build compatibility is exact. Local vulnerability evidence must be independently trustworthy and current; fixture evidence is explicitly synthetic, not public advisory coverage. More ecosystem/platform/real-project fixtures, stronger secret detection, broader explanation labels and independently managed trust refresh remain future work.

The proof binds approved input bytes and configured checks. It is not proof that packages are harmless, a production rollout, a hosted service requirement, or Socket parity.
