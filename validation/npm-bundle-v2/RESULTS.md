# npm bundle ranges and main CLI: local results

Baseline: `b626315`. Final acceptance source: `8564d49213dba5fb861d5152361057bad43def90`. Runtime: `bd626793db14e2e135a7a145e0b6c6c0a913e78ce7cb7d10e73cddd468f3732a`.

Implemented `pkgxray bundle prepare|verify|install|build` with help, current-directory defaults and strict option handling. The standalone bundle command is retained and shares the same implementation. npm range declarations validate the exact version already locked at the nearest dependency location; they never select another version or alter the artifact route. npm node-semver 7.8.5 is vendored unmodified with ISC license and a SHA256 file inventory. No installed runtime dependency or account is required.

The existing 59 acceptance cases and contracts are unchanged. Twenty-five new cases were frozen at commit 6294853 before implementing the feature. [Full baseline/candidate matrix](FULL-MATRIX.md) and [machine-readable results](full-matrix.json) include every expected exit/reason, filesystem/network outcome, setup and actual result.

| Criterion | Final actual |
|---|---|
| Acceptance, three fresh runs | 252/252 |
| Unauthorized installs/builds in negative cases | 0/135 |
| Supported positive cases completed | 117/117 |
| Expected reasons matched | 252/252 |
| Offline cases with zero network attempts | 165/165 |
| Jev install verdict parity | 21/21 |
| Skipped acceptance cases | 0/252 |
| Independent persisted-audit/filesystem/trace recheck | 252/252 |

No root or package lifecycle marker ran. All negative cases retained the previous install and invoked no build. Approved install/build cases completed 45/45 across three runs. All 75 executions of new range/CLI cases fetched only exact lockfile artifact paths during preparation; the six new warm-cache cases had setup-verified integrity. The fixed protected build command uses the main CLI and ignores writable scenario fields. Jev remains optional advisory; no pilot live API calls or spending occurred.

| Group | Baseline passed/cases | Final passed/executed | Skips |
|---|---|---|---|
| v1 regression | 59/59 | 177/177 | 0 |
| new ranges and CLI | 5/25 | 75/75 | 0 |
| prepare | 15/29 | 87/87 | 0 |
| verify | 26/27 | 81/81 | 0 |
| install | 13/16 | 48/48 | 0 |
| build | 3/5 | 15/15 | 0 |
| jev | 7/7 | 21/21 | 0 |

The new suite improved from 5/25 baseline outcomes to 25/25 on every candidate run. The fourteen new positive cases were unsupported on baseline and now complete; the five baseline passing negative checks remain passing. Six baseline cases could not prepare a range bundle, and this is recorded as unsupported setup rather than a skipped or passed final command. These are feature-coverage and diagnostic gains, not a claim that the old range refusal allowed unauthorized installs. All 59 previously supported cases remain successful in the identical frozen regression suite (177/177 executions).

## Checks, failures and fixes

- Five control-removal tests were all detected (5/5): signature, archive verification, revocation, required bundle and the new range match. Removing the range check caused the direct outside-range case to export PREPARE_APPROVED instead of refusing; the real candidate refuses it before fetching.
- Fixed semver examples cover zero-major carets, tildes, comparators, unions, hyphens, default prerelease exclusion and explicit prereleases. Graph regressions cover scoped/dev edges and refusal of an incompatible nearest package even when an ancestor satisfies the declaration. CLI checks cover both entrypoints, help without side effects, malformed/duplicate options and rejection of install-time Jev flags.
- First 25-case candidate run and the combined preflight passed. Fixture review corrected warm range cache setup to use the matching range archive; setup now verifies its integrity before a test starts. Early exploratory results are retained and excluded from final release counts.
- Two early full test runs recorded 1212 passed, 1 failed and 5 skipped because README expansion exceeded the existing 50-line limit (the second process had loaded the interim README before the final one-line fix). The README was shortened to a guide link. The limit/assertion and all acceptance expectations were retained. Raw failed logs remain in checks/ and checks-final/.
- Final macOS tests: 1213/1218 passed, 0 failed, 5 existing opt-in/platform skips. Clean Linux checkout: 1192/1218 passed, 0 failed, 26 existing optional backend/platform skips. Full skip names/reasons are recorded in the Linux JSON and logs. None is in the mandatory acceptance suite. Lint and the 84-fixture static calibration benchmark passed.

## Timing and portable range demo

Twelve matched fixture pairs, comparing the existing b626315 signed-bundle installer with this signed-bundle installer on the same Linux image: baseline p95 2243.38 ms, candidate p95 2250.91 ms, paired added p95 +362.53 ms. Both use the standalone entrypoint, unchanged exact-version fixture workload, fresh offline staging/cache and no concurrent test workload. Preparation is excluded. Nearest-rank p95 over twelve samples is the largest sample; this is not a production latency prediction. [Every timing pair](timing.json).

The copied **range bundle** from `cli-build` passed native local verification through `node bin/audit.js bundle verify`, then the fixed Linux protected build installed three packages and returned BUILD_APPROVED/value 42 with zero lifecycle markers and zero network attempts. [Exact demo commands and receipts](../npm-bundle-pilot-v1/v2-portable-demo/results.json).

## Reproduction

From `/Users/jackadamslovell/Documents/pkgxray-bundle-cli`, with the existing local test image:

```sh
node bin/audit.js bundle --help
PKGXRAY_BUNDLE_V2=all python3 ci/npm-bundle-v1/run-candidate.py replay-v2-1
PKGXRAY_BUNDLE_V2=all python3 ci/npm-bundle-v1/run-candidate.py replay-v2-2
PKGXRAY_BUNDLE_V2=all python3 ci/npm-bundle-v1/run-candidate.py replay-v2-3
PKGXRAY_RECHECK_OUTPUT=validation/npm-bundle-v2/replay-recheck.json python3 ci/npm-bundle-v1/recheck-results.py replay-v2-1 replay-v2-2 replay-v2-3
python3 ci/npm-bundle-v1/local-demo.py replay-v2-3 replay-v2-portable
```

Use fresh labels. [CLI examples and support guide](../../ci/npm-bundle-v2/README.md). Nothing was pushed, published or deployed. The original pilot worktree and its edits were preserved. Generated reports make raw sourceDirty flags true; runtime files were frozen and every snapshot has the same recorded build identity.

## Remaining scope

Peers, workspaces, optional/platform-specific trees, aliases, tags and non-registry sources remain unsupported. Lifecycle scripts stay disabled. Fresh bundles/approvals are needed after a scanner upgrade. Local key onboarding, stronger independently managed trust/evidence refresh and a separately scoped real-project trial are still future work. The protected configuration, keys, clock, policy and freshness assumptions from v1 remain; an offline verifier cannot learn a revocation it has not received. Jev explanation usefulness beyond existing local explanations remains unproven. This is proof of approved inputs for one configured runner, not package harmlessness or Socket parity.
