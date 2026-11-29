# Complete optional dependency bundles: local results

Candidate runtime tested: `583a28957fe21c0c9b413104acbad154492b427f`; BUILD_ID `c457e603a558e40cc3498e65d35fdb4f1b8d4869dd91756f8872e7c2b5391238`. Baseline `116589c0adc6837e2fca06adeb48427d35d883cf`. This is one managed Linux Node22/npm10.9.9 fixture runner, not native cross-platform support, independent detection validation or Socket parity. No push, publish, deployment or version bump.

|Measurement|Baseline|Candidate: three clean repeats|
|---|---|---|
|Frozen optional matrix|0/32 passes;32 unsupported;0 skipped|96/96;0 skipped|
|Approved complete protected builds|Unsupported|48/48|
|Negative cases refused, previous bytes preserved|Unsupported|48/48|
|Unauthorized negative promotions/builds|Unmeasured|0/48|
|Expected terminal audit reason/digest|Unsupported|96/96|
|Offline commands with no INET attempt|Unmeasured|60/60|
|Lifecycle marker absent|Unmeasured|96/96|
|Prep and operation boundary proofs|Feature unavailable|96/96|

Baseline feature absence is not counted as a passing negative or a skipped case. This measures supported input coverage, not a reduction from proven baseline unauthorized optional installs. Initial discovery found the legacy helper permits optional omissions, but the baseline bundle rejected these graphs before that path was reachable. The new bundle path demands the full selected tree and leaves ordinary installer semantics unchanged.

## Full frozen case matrix

[Contract](../../ci/npm-optional-contract-v1/matrix-v1.json) records stage, fixture, setup, command and expected filesystem/network outcomes. Raw reports and their retained workRoots contain exact actual commands, process exits, reasons, signed archives, inventories, cache evidence, configuration snapshots and syscall traces. This table is generated from those reports.

|ID|Fixture / cache|Expected exit and reason|Baseline|Final1 / 2 / 3|
|---|---|---|---|---|
|OC-001|direct / cold|0: BUILD_APPROVED|Unsupported|PASS / PASS / PASS|
|OC-002|direct / warm|0: BUILD_APPROVED|Unsupported|PASS / PASS / PASS|
|OC-003|transitive / cold|0: BUILD_APPROVED|Unsupported|PASS / PASS / PASS|
|OC-004|transitive / warm|0: BUILD_APPROVED|Unsupported|PASS / PASS / PASS|
|OC-005|optional-parent-required-child / cold|0: BUILD_APPROVED|Unsupported|PASS / PASS / PASS|
|OC-006|optional-parent-required-child / warm|0: BUILD_APPROVED|Unsupported|PASS / PASS / PASS|
|OC-007|shared-required-and-optional / cold|0: BUILD_APPROVED|Unsupported|PASS / PASS / PASS|
|OC-008|shared-required-and-optional / warm|0: BUILD_APPROVED|Unsupported|PASS / PASS / PASS|
|OC-009|dev-optional / cold|0: BUILD_APPROVED|Unsupported|PASS / PASS / PASS|
|OC-010|dev-optional / warm|0: BUILD_APPROVED|Unsupported|PASS / PASS / PASS|
|OC-011|nested / cold|0: BUILD_APPROVED|Unsupported|PASS / PASS / PASS|
|OC-012|nested / warm|0: BUILD_APPROVED|Unsupported|PASS / PASS / PASS|
|OC-013|scoped / cold|0: BUILD_APPROVED|Unsupported|PASS / PASS / PASS|
|OC-014|scoped / warm|0: BUILD_APPROVED|Unsupported|PASS / PASS / PASS|
|OC-015|cyclic / cold|0: BUILD_APPROVED|Unsupported|PASS / PASS / PASS|
|OC-016|cyclic / warm|0: BUILD_APPROVED|Unsupported|PASS / PASS / PASS|
|OC-017|denied-transitive-optional / cold|3: DEPENDENCY_DENIED|Unsupported|PASS / PASS / PASS|
|OC-018|missing-archive-warm-cache / warm|3: ARCHIVE_MISSING|Unsupported|PASS / PASS / PASS|
|OC-019|altered-archive-warm-cache / warm|3: ARCHIVE_DIGEST_MISMATCH|Unsupported|PASS / PASS / PASS|
|OC-020|stale-evidence / cold|3: REQUIRED_EVIDENCE_STALE|Unsupported|PASS / PASS / PASS|
|OC-021|revoked-approval / cold|3: APPROVAL_REVOKED|Unsupported|PASS / PASS / PASS|
|OC-022|root-lock-optional-mismatch / cold|3: DEPENDENCY_SET_MISMATCH|Unsupported|PASS / PASS / PASS|
|OC-023|archive-lock-optional-mismatch / cold|3: DEPENDENCY_SET_MISMATCH|Unsupported|PASS / PASS / PASS|
|OC-024|unreachable-optional-orphan / cold|3: DEPENDENCY_SET_MISMATCH|Unsupported|PASS / PASS / PASS|
|OC-025|wrong-optional-flags / cold|3: DEPENDENCY_SET_MISMATCH|Unsupported|PASS / PASS / PASS|
|OC-026|post-npm-selected-node-missing / cold|3: INSTALL_TREE_INCOMPLETE|Unsupported|PASS / PASS / PASS|
|OC-027|dependency-optional-overlap / cold|3: UNSUPPORTED_INPUT|Unsupported|PASS / PASS / PASS|
|OC-028|dev-optional-overlap / cold|3: UNSUPPORTED_INPUT|Unsupported|PASS / PASS / PASS|
|OC-029|required-peer-intersection / cold|3: UNSUPPORTED_INPUT|Unsupported|PASS / PASS / PASS|
|OC-030|optional-peer-metadata / cold|3: UNSUPPORTED_INPUT|Unsupported|PASS / PASS / PASS|
|OC-031|platform-os-defined / cold|3: UNSUPPORTED_INPUT|Unsupported|PASS / PASS / PASS|
|OC-032|workspace-defined / cold|3: UNSUPPORTED_INPUT|Unsupported|PASS / PASS / PASS|

## Measured changes and scope

The policy explicitly selects `npm-complete-optionals-v1`. Root/lock and archive/lock metadata, nearest versions, finite cycles, shared required/dev paths and exact role flags are validated. Every selected archive is scanned, approved and bound to the signed project/lock inputs. Missing evidence, denied dependencies and missing/altered archives fail closed even with warm caches. All bundle models use trusted internal complete-tree verification. A real npm-success fixture then removes a selected optional package; `INSTALL_TREE_INCOMPLETE` prevents promotion. The proof retains actual npm CLI hash/exit0 and selected-before/after data.

The new mode refuses peers/peer metadata, workspace links, platform/engine fields and same-manifest optional overlaps. Required-peer mode remains separate; default behavior remains unchanged. Optional support is bundle-only: authenticated snapshot, protected review and observation-preparation graph contracts are unchanged. Lifecycle scripts stay disabled; trusted build-fixture code intentionally requires harmless fixture modules. This is proof of approved inputs, not proof that arbitrary package/build code is harmless.

The independent retained-artifact checker passed 96/96, zero skips, with 60/60 signature mathematics checks and 102 archive/SRI checks. It validates actual bytes, raw protected-configuration and network syscalls, exact previous sentinel, receipts and source/lock/policy bindings rather than trusting success flags. Revoked or altered negative artifacts are checked as intended refusal, not authorized proof. Historical checks do not renew trust or discover unseen offline revocations.

## Runner correction and retained failures

The initial functional32-case run passed, but a read-only access probe found `/work/operator` was a writable alias of read-only `/operator`. All affected optional and old standard-suite reports were quarantined as provisional; their bytes remain intact. A bind-ownership workaround exposed inconsistent VirtioFS UID mapping and an unreadable prep key, so it was rejected. The fixed runner seals public root-owned0444 config in native Linux Docker volumes, mounts both aliases read-only, gives the private key only to prep and destroys each operation volume. It records raw before/after mount/status/ownership, actual chmod/write denial and public config hashes. Previous installation preservation checks exact sentinel bytes and tree entries.

A trusted revocation setup initially hit EACCES on its outside-worker staging file; that aborted20/32 run is retained. The controller mutation now changes only its private staging copy before sealing. ARM64 uses `fchmodat`; an earlier chmod-only trace missed those raw observations. Those runs were also retained as provisional, tracing was corrected and the separate checker approved a complete initial32-case run before final repeats. Aborted partial drivers and their unexecuted tails are not counted as completed acceptance, passes or skips. One orphan keyless volume from an aborted run was identified by public hashes and removed by its exact own ID. See iteration/status manifests for exact run labels, counts, exit143 and the measurement-contract commit-order exception. No expected product outcome was weakened.

## Existing evidence and limits

The unchanged84+30 standard bundle contracts were rerun three times at this source:342/342. Original audit checks252/252+90/90, physical artifact checks342/342, and mandatory immutable-operator checks342/342 corroborate the results. The compiler now requires the fourth boundary proof and raw native-volume records, so old same-BID provisional reports cannot qualify. Six fresh fixture gate records are in [the new evidence index](../v2-optionals-release/evidence.json); historical records are untouched. The [scorecard](../../docs/2.0-readiness.md) remains6/34, ready:false.

Collateral unchanged suites passed: authenticated observations93/93 macOS and93/93 Linux separately; raw changes216/216; protected review69/69; Action adapter24/24; preparation60/60 plus6/6 publication regressions. Preparation retained recheck60/60,30signatures,105public files,75traces. General tests and lint logs are under `rechecks/`; general-suite existing optional/platform skips are separate from zero-skip acceptance.

## Timing and bundle payload

Protected build operation p95: **1316.05 ms**, n=48. This includes offline installation and the inert trusted build, with concurrent machine load. It is not paired added install latency; that and the frozen100-dependency4CPU/8GiB/100-sample benchmark remain unmeasured. Baseline optional timing is unsupported.

Actual signed bundle payload: **2759–6673 bytes**, p95 6673, n=48; includes compressed dependency archives and manifest. Operator/trust/key/config storage is separate.

## Reproduce

Use this local candidate checkout and the pinned local image reported in summary.json. Image tooling preparation is a separate explicit network step; fixture operations then run with network none. Do not use a published CLI assumed to contain this unreleased capability.

```sh
python3 ci/npm-optional-contract-v1/run.py --source 583a28957fe21c0c9b413104acbad154492b427f --label repro-optional-positive --case OC-001
python3 ci/npm-optional-contract-v1/run.py --source 583a28957fe21c0c9b413104acbad154492b427f --label repro-optional-omission --case OC-026
python3 ci/npm-optional-contract-v1/run.py --source 583a28957fe21c0c9b413104acbad154492b427f --label repro-optional-full
node --test test/bundle-complete-optionals.test.js test/bundle-optionals-regressions.test.js
npm test
npm run lint
```

Use fresh labels to avoid overwriting evidence. The first command demos a complete protected build; the second proves missing-node refusal after actual npm success. Repeat the full command three times with distinct labels, then run optional-recheck.py against their three results.json files. Exact old-suite/independent-check reproduction is documented in validation/v2-optionals-hardened-integration. All fixtures are inert and use no real credentials or live Jev requests.

## All retained attempt reports

This inventory preserves raw outcomes and hashes ([machine catalog](iteration-catalog.json)). A provisional PASS is not accepted final evidence. Partial rows represent executed cases only; unexecuted tails from stopped drivers are explicitly excluded, not counted as zero-skip completed runs. Small diagnostic filters intentionally select one case. Status sidecars and quarantine manifests record the reason for each stop or superseded measurement.

|Attempt|Observed /32 or diagnostic subset|Raw passed|Unsupported|Status|
|---|---|---|---|---|
|baseline-32-final|32|0|32|Historical/provisional; not final|
|baseline-32-v1|32|0|32|Historical/provisional; not final|
|baseline-32-v2|32|0|32|Historical/provisional; not final|
|baseline-diagnostic-1|1|0|1|Diagnostic subset; not final|
|baseline-hardened-32|32|0|32|Historical/provisional; not final|
|baseline-native-hardened-32|32|0|32|Historical/provisional; not final|
|baseline-native-hardened-final|32|0|32|Historical/provisional; not final|
|baseline-traced-final|32|0|32|Baseline comparator: unsupported|
|candidate-diagnostic-1|1|1|0|Diagnostic subset; not final|
|candidate-final-1|32|32|0|Historical/provisional; not final|
|candidate-final-2|12|12|0|Historical/provisional; not final|
|candidate-hardened-final-1|32|32|0|Historical/provisional; not final|
|candidate-hardened-final-2|9|9|0|Historical/provisional; not final|
|candidate-hardened-initial|20|20|0|Historical/provisional; not final|
|candidate-hardened-initial-2|32|32|0|Historical/provisional; not final|
|candidate-initial|32|32|0|Historical/provisional; not final|
|candidate-traced-final-1|32|32|0|FINAL accepted|
|candidate-traced-final-2|32|32|0|FINAL accepted|
|candidate-traced-final-3|32|32|0|FINAL accepted|
|candidate-traced-initial|32|32|0|Historical/provisional; not final|
|mutant-completeness-OC026|1|0|0|Deliberately weakened control; not production|
|native-operator-diagnostic-1|1|1|0|Diagnostic subset; not final|
|native-operator-revocation-diagnostic|1|1|0|Diagnostic subset; not final|
|traced-smoke-OC001|1|1|0|Diagnostic subset; not final|
|traced-smoke-OC021|1|1|0|Diagnostic subset; not final|
|traced-smoke-OC026|1|1|0|Diagnostic subset; not final|

General suite: **1464/1469 passed,0failures,5existing optional/platform skips**; lint passed. The new71supplement+7graph cases also passed234/234 over three repeat runs, zero skips. General logs are retained separately from required acceptance counters.

Removed-control checks: the optional artifact checker detects5/5benign corruptions despite retained success flags. The separate OC026 mutant disables only complete-tree verification in a disposable scanner, regenerates legitimate policy/approval signatures and wrongly promotes an incomplete install; the unchanged expected outcome detects1/1. Original runtime and measured harness are unchanged. Mutation reproduction: `python3 ci/npm-optional-contract-v1/mutate-completeness.py --source 583a289 --label UNIQUE`. [Raw control-removal result](mutant-completeness-OC026/results.json) and [full lane status catalog](lane-iteration-catalog.json) retain the details.

Remaining audit granularity: a missing-file error has the correct reason and final bundle/input digest, while package-specific archive-digest attribution is currently present for missing-node errors only. This does not grant installation; finer per-package attribution remains a follow-up. Broader native platforms/workspaces/conditional dependencies, performance targets and independent detection/user validation remain open. Changing source or package version changes BUILD_ID; freeze the final release version before final source-bound validation.
