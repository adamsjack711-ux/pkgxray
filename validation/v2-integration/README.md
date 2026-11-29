# 2.0 integrated engineering checkpoint

This is an internal fixture result, **not a 2.0 release approval or Socket parity**.
The public package version is deliberately still 1.5.1. Work is isolated on
`work/2.0-integration`; existing worktrees and the private usage dashboard remain separate.
No publication, deployment, real malware execution or paid Jev calls occurred in this wave.

## Source and baseline

Baseline: `b536a89a376266936658a8a2888e74b66f4d0997`.
Final runtime source: `d8e5b85` (platform-refusal fix), captured for final raw runs
at `fb32739433a71a2630a8ce4a166997b64669f234`.
Runtime BUILD_ID: `3f666984965d97e71ed80565fb3b5953d9a6b42fb049f5bb0b9afbd3160165b0`.
Later workflow, evidence, test-harness and documentation changes retain this runtime identity.
The final report commit is discoverable with `git log -- validation/v2-integration/README.md`.

## Same-contract outcomes

| Frozen suite | Baseline | Integrated candidate | Skips |
|---|---:|---:|---:|
| Credential evidence / safe contrasts | 11/25 | 25/25 | 0 |
| Original signed-bundle cases | 84/84 | 252/252 across 3 runs | 0 |
| Required peers plus separate orphan regression | 5/30 | 90/90 across 3 runs | 0 |
| Combined bundle suite | 89/114 | 342/342 across 3 runs | 0 |
| Offline update review v1 + v1.1 + v1.2 + v1.3 | 0/72, command unsupported | 216/216 across 3 runs | 0 |
| Existing calibration, exact verdict labels | 74/84 | 74/84 | 0 |
| Existing adversarial severity ratchet | 180/180 | 180/180 | 0 |
| Existing former-holdout severity ratchet | 20/20 | 20/20 | 0 |

The [full integrated matrix](FULL-MATRIX.md) lists every case and all repeats.
The linked lane matrices retain exact setup, fixture, command and filesystem/network
expectations: [bundles](../v2-bundle-portability/FULL-MATRIX.md),
[update review](../v2-update-review/RESULTS.md), [detection](../v2-detection/RESULTS.md).
Unsupported baseline features are explicitly not successes. The peer improvement
is supported compatibility/diagnostics, not fewer measured unauthorized installs:
the baseline already refused unsupported peer installations. Credential signals
surface REVIEW, including legitimate authentication; they do not establish malware.

## Final Linux bundle outcomes, actual denominators

The six raw final runs are `v2-release-candidate-{1,2,3}-{legacy,peers}`.
They ran on one disposable Linux arm64/Node22 fixture runner with local inert
archives and no real credentials. Jev enforcement is disabled; 21 additional
advisory-only mock cases exercise the existing Jev modes and labelled examples.

| Measurement | Actual result |
|---|---:|
| All frozen cases | 342/342 pass, 0 skipped |
| Unauthorized installs or protected builds | 0/183 negative cases |
| Positive fixture outcomes, including advisory cases | 159/159 |
| Non-Jev approved prepare/verify/install/build outcomes | 138/138 |
| Non-Jev decision reasons and artifact digests | 321/321 |
| Offline no-network cases, including advisory cases | 204/204 |
| Non-Jev protected offline cases | 183/183, 0 INET attempts |
| Non-Jev lifecycle executions | 0/321 |
| Independent retained installed-byte checks | 66/66 |
| Independent retained previous-tree checks | 276/276 |
| Independently checked retained archives / regular files | 204 / 1092 |

The six registered readiness measurements exclude advisory Jev rows. Positive
prepare/verify/advice outcomes are not all physical installations. Unknown baseline
network fields from unsupported preparation are not silently converted to zero.
Final independent audit/trace checkers pass 252/252 legacy and 90/90 peers;
the signature/archive/installed-byte checker passes 342/342. These verify retained
historical bytes, not renewed production approval or undisclosed current revocation.

The runtime general suite originally passed 1284/1289 with zero failures; final
readiness/binding-only additions bring this to **1293/1298, zero failures**,
recorded in `logs/final-general-tests.log`. Focused readiness/binding checks pass
46/46, Python checker binding methods 4/4 (both checkers per method), and
artifact checker regressions 17/17, all with zero skips.
Five existing general-test skips remain: opt-in real registry proxy, published
README smoke, two real Sigstore/provenance checks, and a Windows-only refusal
case on Darwin. Mandatory acceptance has no skips. Lint and generated browser/
website engine parity pass on the integrated scanner.

## Failures found and corrected

Each lane retains failed/prototype iterations rather than relabelling them.
Detection initially failed generated-engine parity; root regenerated both engines.
Update review initially missed added lifecycle/provenance/license facts, inherited
policy properties, submitted category text and conditional platform inputs.
Required peers initially accepted an orphan lock entry into preparation; bounded
root reachability now refuses it before any fetch. Benign control-removal cases
are detected: detection 2/2, update review 12/12, peers/closure 4/4.

Independent review also caught validation weaknesses: input/key-set and attestation
format gaps in the readiness evaluator, missing raw-report SHA/source bindings,
refreshable audit timestamps after recheck, copied reports counted as repeats, and omitted mandatory independent-check fields.
The final compiler requires exact independent report-byte bindings, distinct real
run workspaces, complete original frozen expectations and original measurement
windows. Regression tests exercise those refusals. This validates consistency;
it cannot prove honest human independence or resist a maintainer falsifying all
raw records and their attestations together. No actual retained product case was
found to fail because of these compiler defects.

`v2-integrated-final-*` reports are a pre-platform-refusal iteration. They are
retained but do not count toward the final source's three repetitions. Likewise,
peer lane 339/339 and update lane 186/186 are earlier iterations. Current final
counts are 342/342 and 216/216 respectively.

## Timing and size, separately

The earlier matched 12-pair three-package workload measured baseline p95
2079.28ms and pre-closure candidate 2072.79ms, paired added p95 +50.47ms.
It predates final runtime changes and does not satisfy the frozen 100-dependency,
100-pair performance gate. Final-source p95 remains **unmeasured**, not zero.
Inert peer exports in the lane measured 8747 bytes for transitive/scoped,
8803 nested and 8770 cyclic; ordinary export 6779 bytes. Stage JSON formatting
changes size and must not be presented as compression improvement. See
[raw timing](../v2-bundle-portability/timing.json) and
[bundle sizes](../v2-bundle-portability/bundle-sizes.json).

## Reproduce locally

Online preparation of the fixture image is explicit; fixture install/build uses
isolated containers. Use fresh labels and keep the retained workspace unchanged.
The frozen harness selects source from HEAD, so commit local source first.

```sh
docker build --tag pkgxray-bundle-pilot:local ci/npm-bundle-v1
npm test
npm run lint
for n in 1 2 3; do
  PKGXRAY_BUNDLE_V2=all python3 ci/npm-bundle-v1/run-candidate.py demo-v2-$n-legacy
  python3 ci/npm-bundle-compat-v1/run.py demo-v2-$n-peers
done
PKGXRAY_RECHECK_OUTPUT=validation/v2-integration/demo-legacy-independent.json python3 ci/npm-bundle-v1/recheck-results.py demo-v2-1-legacy demo-v2-2-legacy demo-v2-3-legacy
PKGXRAY_COMPAT_RECHECK_OUTPUT=validation/v2-integration/demo-peers-independent.json python3 ci/npm-bundle-compat-v1/recheck.py demo-v2-1-peers demo-v2-2-peers demo-v2-3-peers
python3 ci/npm-bundle-v1/recheck-artifacts-v2.py --output validation/v2-integration/demo-artifact-independent.json validation/npm-bundle-pilot-v1/demo-v2-1-legacy/results.json validation/npm-bundle-pilot-v1/demo-v2-2-legacy/results.json validation/npm-bundle-pilot-v1/demo-v2-3-legacy/results.json validation/v2-bundle-portability/demo-v2-1-peers/results.json validation/v2-bundle-portability/demo-v2-2-peers/results.json validation/v2-bundle-portability/demo-v2-3-peers/results.json
node benchmark/v2-detection/run.cjs
node benchmark/update-review-v1/run.js
node benchmark/update-review-v1/run-v1.1.js
node benchmark/update-review-v1/run-v1.2.js
node benchmark/update-review-v1/run-v1.3.js
node --test test/v2-readiness.test.mjs test/v2-evidence-bindings.test.mjs
node scripts/v2-readiness.mjs validation/v2-release/evidence.json
# Expected readiness exit 3: missing required evidence, not release-ready.
```

The [Linux CI workflow](../../.github/workflows/v2-npm-acceptance.yml) repeats the
342 acceptance cases and independent checks on Ubuntu/Node22, without publication
credentials. It has not yet been observed running on hosted CI for this branch;
local fixture success is not a hosted-CI claim or configured branch protection.

## Remaining release gates

The scorecard currently passes only six internal runner metrics out of 34.
Independent accuracy/benign labels, citation usefulness, authenticated protected
PR snapshot production, broader dependency support, native OS/Node/cache cells,
large-workload performance, sustained availability and adoption remain pending.
No external testers or Socket account are available. The independent validation
kit is a protocol and blank form, not fabricated observations. Offline verifiers
need independently supplied current trust/policy and cannot know unseen revocations.
This pilot proves approved inputs under configured boundaries, not harmless packages.
