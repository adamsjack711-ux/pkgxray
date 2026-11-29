# Integrated authenticated-observation checkpoint

This local engineering wave adds a scanner-backed signed-observation producer
and offline verifier. It does **not** implement protected PR enforcement, grant
installation approval, or establish Socket parity. No push, publication or deployment.
The checkout remains version1.5.1.

Baseline: `bafd45ba3789118887c93288ca07a5bbfca885e9`.
Final production runtime commit: `1d84f65`; BUILD_ID:
`b53f08ea8f978b8e0e15a70c86b9af18d62febc6102f41b96214aada45c01e73`.
Final strengthened fixture harness: `f2b939cd49f9251af01c593d004a1a3f68b1c560`.
Later test/documentation-only changes preserve this measured runtime identity.

## Actual results

| Population | Baseline | Final | Skips |
|---|---:|---:|---:|
| New authenticated CLI, 31 unique frozen cases | 0/31; all31 unsupported | 93/93 local executions, 3 complete repeats | 0 |
| Same31 in unprivileged Linux/Node22 offline runner | No new feature support | 93/93, 3 complete repeats | 0 |
| Existing raw update-review, 72 unique cases | 72/72 | 216/216, 3 repeats | 0 |
| Existing bundle acceptance, 114 unique cases | Prior checkpoint342/342 | 342/342, 3 fresh repeats | 0 |
| Existing full test suite plus new tests | Prior1293/1298, 5 existing skips | 1321/1326, 0 failures | 5 existing |
| Lint / generated-engine parity | Passed | Passed | 0 |

The two authenticated runner populations are reported separately, not pooled into
independent coverage or human validation. All93 outcomes in each population match
the frozen reason, preserve project files, run no lifecycle marker and explicitly
retain `installationApproved:false` and `advisoryOnly:true`. Six supported scenario
types include producing observations and policy-blocking an introduced finding;
these are not93 installs. The complete [31-case side-by-side matrix](README.md)
contains each ID, setup, command and actual result. The original28 expectations
and separate1+2 regressions were not weakened.

The Linux fixture controller uses Docker `--network none`, uid1000, no capabilities,
no-new-privileges, read-only source and private tmpfs staging. Its runtime probe is
[runner.json](linux/runner.json); raw six syscall traces and reports are retained.
The separate [Linux checker](../../ci/authenticated-changes-v1/recheck-linux.py)
finds **0 INET connect/send attempts**, binds exact report/trace digests to the
current BUILD_ID and requires all93 frozen outcomes. Project/lifecycle assertions
are made by the fixture harness before cleanup; this checker does not recover
those deleted directories or claim independent human validation. No real keys,
credential stores, account or hosted registry were used.

The existing bundle pilot also has0/183 unauthorized negative outcomes,138/138
non-Jev supported positives,321/321 non-Jev expected audit reasons and0/183
protected offline INET attempts. Independent retained-byte checking passes342/342:
66/66 installed trees,276/276 prior trees preserved,204 archives and1092 regular
files. Legacy252/252 and peer90/90 audit/network rechecks pass. Jev's existing21
mock advisory checks pass separately; no live Jev call or AI authority was added.

The five general-suite skips remain the existing opt-in real registry proxy,
published README smoke, two real Sigstore/provenance cases and a Windows-only
refusal test on Darwin. Required acceptance has zero skips.

## Iterations and independent review

Independent review reproduced a draft revocation-ID mismatch, a private license
label escaping a syntax-only filter, and acceptance of Node execArgv preloads.
Canonical payload identity now matches the exact producer-reported revocation ID;
a finite explicit license list refuses arbitrary labels; authenticated commands
reject recognized preload/loaders. All3 closure probes pass. Preloads can execute
before refusal, so a trusted clean launcher remains required.

The revocation-ID correction was authored in parallel before its separately
frozen regression; no measured pre-fix identity gain or test-first ordering is
claimed. The two other regressions measured0/2 before correction and2/2 after.
Three isolated archived-copy control removals are detected3/3: signature,
revocation and exact project-input byte binding. Their intended failures are
separate from acceptance pass totals.

Harness iterations are preserved: producer output initially requested Markdown
while the harness parsed JSON, and a disposable comparison output initially
already existed before preparation. Both setup mistakes were corrected without
editing expected outcomes. The Linux image lacks Git; the harness now records
null Git metadata while still recomputing and checking actual runtime identity.
Prior repeats before explicit producer advisory-field assertions are preserved
in `iteration-before-explicit-advisory-observations/`; final repeats contain the
observed fields for every outcome.

## Timing and metadata size, separately

Final local fixture CLI p95: **163.03ms** across93 commands. Linux-under-strace
CLI p95: **549.42ms** across93 commands. These are unpaired mixed operations,
exclude fixture setup and comparison snapshot preparation, and run on a shared
host. They do not measure added install time or satisfy the frozen100-dependency/
100-pair performance target. Final-source added install p95 remains unmeasured.
The [transitive local demo](demo.json) produces two8921-byte observation envelopes;
that is observation metadata size, not portable install-bundle size or a compression
claim. Earlier bundle-size/performance results retain their original runtime IDs.

## Exact local reproduction

```sh
node benchmark/authenticated-changes-v1/demo.js
node benchmark/authenticated-changes-v1/run.js
node benchmark/authenticated-changes-v1/run-v1.1.js
# Repeat the previous two commands three times for the local acceptance count.
docker build -t pkgxray-bundle-pilot:local ci/npm-bundle-v1
sh ci/authenticated-changes-v1/run-linux.sh validation/authenticated-changes-v1/replay-linux-NEW
npm test
npm run lint
node scripts/v2-readiness.mjs validation/v2-release/evidence.json
# Expected readiness exit3: 6/34 supported internal gates, not release ready.
```

Use a fresh Linux output path. Image construction is the explicit online step;
fixture verification runs without networking. Linux reports may have null Git
commit because that image has no Git; the controller and actual source BUILD_ID
are recorded independently. Existing bundle and raw-review reproduction commands
are unchanged in the [prior integrated checkpoint](../v2-integration/README.md);
use new labels to preserve retained evidence.

## What remains

The six registered internal bundle readiness measurements were recompiled from
these new exact-source checks; old runtime proofs are preserved in
`prior-runtime-evidence/`. Readiness remains6/34, with no missing evidence counted
as zero or success. This wave establishes a reusable local observation primitive,
not authenticated mandatory PR enforcement. Next work is a protected workflow
that independently selects base/head inputs and provisions immutable trust/policy,
without exposing signing keys or executing PR code in the trusted producer.

Independent labels, external testers, matched Socket comparison, provenance and
maintainer history, workspace/optional/platform compatibility, native protected
runners, realistic performance and real-user adoption remain pending. An offline
verifier cannot know a revocation it has not received. A trusted signer or host
can fabricate attestations; approved inputs are not proof of harmless packages.
