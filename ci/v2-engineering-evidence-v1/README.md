# Internal engineering evidence v1 — proposed, unapproved

The catalog freezes the full146-case universe and deterministic populations before implementing this independent measurement. Historical fixture outcomes were already known; no test-first product claim is made. Complete-inventory credit is limited to62 unique non-advice positive scenarios (186 observations in three runs). All77 refusals and7 advice scenarios remain explicit exclusions;40 offline negatives form a separate120-observation trust population. Positive controls do not inflate the trust denominator. Repeats and repeated graph shapes are not new independent examples.

The checker must inspect retained bytes, signatures, graph closure, lock integrity, approvals and actual invalid conditions, including prepare/verify cases that preserve prior node_modules. Original audit times govern validity; compilation cannot refresh evidence. Missing evidence is a failure. No dataset is registered by this catalog, and no readiness gate is claimed met. Root and independent reviewer must assess scope and results before registration. Unsupported layouts and native cells remain explicit; this pilot is one Linux arm64 Node22 runner.

## Independent retained-byte recheck

```sh
python3 ci/v2-engineering-evidence-v1/verify.py --output validation/v2-engineering-evidence/replay-NEW.json
python3 ci/v2-engineering-evidence-v1/test-verify.py
```

The output path must be new. The default selects all nine original three-run reports (legacy84, peer30, optional32). An explicit `--reports-index INDEX.json` can supply the exact nine keyed paths (`1/legacy` through `3/optionals`); complete immutable populations and distinct source workroots remain mandatory. This supports benign copied-artifact regression tests, never automatic dataset approval.

The checker independently computes current and retained source identity without importing product code; checks original process exit/stdout against terminal audit bytes; verifies each original public snapshot digest; and checks Ed25519 mathematics using Node builtin crypto only. Complete inventory checks cover prepare/verify as well as installed/build trees: graph reachability including required peer/optional edges, exact root-lock declarations, signed identities, archive SHA256/SRI and graph metadata, historical policy/trust/evidence validity, approvals, and installed regular files/receipt bindings where applicable. Signatures intentionally invalid in refusal fixtures are counted separately. Negative paths require their actual reason-specific invalid condition and exact preserved prior sentinel. Refusal records are not claims that their remaining artifacts are valid or current.

This checker supplements the existing audit/network/native-volume boundary checkers; it does not replace their raw syscall/mount proof or independently reexecute scanner analysis. Hashes bind evidence to signed claims, not prove the scanner truthful. It checks graph resolution and exact metadata, not a second independent semver solver. Existing best-effort source/privacy tests do not guarantee arbitrary secret detection. Policy/trust validity is checked at original audit time; offline verification cannot know unseen revocations, and these original short-lived approvals are not renewed. Evidence freshness for possible future scorecard review is bounded by the earliest original audit plus seven days.

Initial checker iteration1 retained186/186 inventory and111/120 trust: stale-trust and missing-policy cases still had valid signatures, and unknown peer capability was in policy rather than body. Correcting those checker assumptions yielded iteration2 and strengthened iteration3 at186/186 and120/120. No product or expected outcome changed. A first mutation-test setup hit copied0444 permissions; it was corrected by chmod on the disposable copy only. These are verifier/setup iterations, not product protection improvements.

## Explicit trust population phase exclusions

The40 trust-negative scenarios are ALL original refusals whose predeclared stage is offline `verify`, `install` or `build`. They are not all trust failure surfaces. Every original `prepare` refusal remains in the full146-case ledger but receives no complete-inventory or trust-rejection credit here. In particular OC020 (`REQUIRED_EVIDENCE_STALE`) exercises stale required evidence during online preparation; OC022 root-lock optional-map mismatch, OC023 archive-lock optional-map mismatch, OC024 orphan locked node and OC025 incorrect optional flags exercise preparation graph/metadata validation. Their exclusion follows original phase, not observed success or perceived severity. They do not exercise signed-body model tampering in the32-case matrix; that is separately frozen in supplement-v1.1 and is not silently added to this population.

Conversely legacy `verify-incomplete-bundle` (`DEPENDENCY_SET_MISMATCH`) is included because its original stage is offline verify. The same reason code does not make different stages interchangeable. The ledger preserves every excluded case and exact original expectation; the scoped120-observation result must never be described as complete coverage of all trust/preparation/model-tampering surfaces.

Peer review identified that the independent graph traversal seeded dependency/dev/optional roots but omitted root-only peer declarations. The checker now includes root peer declarations and a dedicated root-peer-only regression. Current-source rechecks must still match the frozen catalog BUILD_ID; a later runtime change cannot be covered by relabeling these historical runs.

## Explicit historical-source mode

When runtime source has changed, the default command refuses the old catalog rather than re-labeling old measurements. To independently recheck c457 historical bytes explicitly:

```sh
python3 ci/v2-engineering-evidence-v1/verify.py \
  --historical-source-root /Users/jackadamslovell/Documents/pkgxray-2.0-compatibility-contract \
  --output validation/v2-engineering-evidence/historical-replay-NEW.json
PKGXRAY_TEST_HISTORICAL_SOURCE_ROOT=/Users/jackadamslovell/Documents/pkgxray-2.0-compatibility-contract \
  python3 ci/v2-engineering-evidence-v1/test-verify.py
```

The explicit source root is hashed independently and must equal the unchanged frozen catalog source plus every retained scanner snapshot. The output reports both current and historical runtime hashes, `currentSourceMatches`, `historicalOnly:true`, `ready:false`, and `readinessGateClaim:false`. Historical output cannot support the changed current runtime. A source mismatch is refused, never silently accepted.

## Pinned fresh candidate evaluation

`evaluation-v1.json` freezes the separately selected final73241f8/ac673 runtime before candidate evaluation. It references the unchanged catalog (including its c457 baseline metadata). New candidate reports require both `--candidate-build-id ac673fcc7dd0d4dea4ca82c21461e4a5b31b04b54068b6afc9c51f0002f712cb` and `--reports-index NINE-PATHS.json`. The argument must equal this evaluation contract, independently hashed current runtime, and all nine retained scanner roots. Each raw report must identify source commit73241f89d1ad289234dac6042a7afd4802035036, complete original cases/expectations and a distinct workroot. No report-selected or automatically adopted build identity is accepted.

Candidate output retains `baselineCatalogSourceBuildId:c457...` separately from `evaluatedSourceBuildId:ac673...`, with `currentSourceMatches:true` and `historicalOnly:false`; `ready:false`, dataset approval and readiness claims remain false pending review. Old c457 reports cannot pass fresh candidate mode, even with a correct candidate argument. Historical and candidate modes are mutually exclusive.

## Proposed proof compilation (not dataset registration)

Separate `inventory-coverage-expected-v1.json` and `trust-tampering-rejection-expected-v1.json` freeze186 and120 expected observations, including exact case/run/stage/reason/group and full146-ledger digest. The compiler accepts only explicit fresh candidate inputs:

```sh
node ci/v2-engineering-evidence-v1/compile.mjs \
  --reports-index validation/v2-engineering-evidence/candidate-reports-index.json \
  --byte-check validation/v2-engineering-evidence/candidate-final-byte-recheck.json \
  --checks-directory validation/v2-engineering-base-release \
  --optional-check validation/v2-engineering-evidence/optional-final-byte-recheck.json \
  --output-directory validation/v2-engineering-evidence/proposed-metrics-NEW
```

It requires all four original342-case checkers (`legacy-independent.json`, `peers-independent.json`, `artifact-independent.json`, `boundary-independent.json`), exact source/report-byte and row-set bindings, mandatory audit/boundary checks, optional96-case proof and the independent306-case byte result. Raw observations are joined to the separate immutable proposed manifests. No expected value is treated as measured evidence. Expiry uses the earliest original audit plus seven days; compilation does not refresh it. Input bytes and current runtime are checked again before output. An existing output directory is refused. The compiler emits only two internal proof records and their index, with explicit `datasetApproved:false` and `readinessGateClaim:false`; an independent review and separately authorized catalogue registration are still required.

## Final proposed evidence, awaiting registration review

Fresh candidate source73241f89/ac673 completed186/186 complete-inventory observations (62unique scenarios) and120/120 offline trust-refusal observations (40unique), zero skips. The independent result inspected291 signatures:282 mathematically valid and9 intentionally invalid;519 valid archive/SRI visits across20 unique archive contents and1980 archive-file visits. Three fresh optional runs independently passed96/96; original legacy/peer342 observations passed their four independent audit/artifact/boundary checks. Compiler controls passed12/12 (one valid compilation and11 rejected corruptions). These are coverage of this declared fixture population, not independent sample counts.

Trust group numerator/denominator: archive24/24; expired approval3/3; manifest3/3; missing policy3/3; missing trust3/3; revoked approval12/12; revoked signer3/3; signature6/6; stale trust3/3; unknown signer3/3. Other predeclared offline refusals57/57 remain separately named; they do not add new required categories.

Actual invalid-condition checks are deliberately fixture-specific: signature mathematics for altered signed body/signature; missing/archive SHA mismatch or archive symlink; declared signer absent/revoked; revoked archive/payload identities in original locally supplied policy/trust; original approval age and document validity windows; missing public documents proved by the exact exported file set; graph/input/policy/source/approval-schema mismatches; and selected-node omission via the separately corroborated actual-npm fault. This is not an independent general-purpose replacement verifier, exhaustive malformed-input proof, second semver solver or an assertion of current remote revocation knowledge. The trusted host/operator can fabricate fixtures or attestations; source/snapshot/hash bindings establish consistency, not honesty. Existing raw syscall and native-volume checks remain required by compilation.

The compiled `proposed-metrics-final/` records remain `datasetApproved:false` and `readinessGateClaim:false`. Proposed expected manifests and their exact digests require root and peer review before any separately authorized `approved-datasets.json` registration. Registering these bounded internal populations must retain the full146 exclusion ledger and Linux/Node/capability limits.

## Reviewed registration checkpoint

Root scope/source/compiler review and peer review registered **two bounded internal populations**, recorded in `ci/v2-readiness-v1/engineering-inventory-trust-review-v1.json`. Derived approved case manifests preserve every original expected row and reference the unchanged proposed-manifest digests. Original proposed records remain unapproved historical inputs; the reviewed combination records explicitly reference their bytes and registered populations. This is internal engineering review, with no external reviewer or independent-labelled detection claim.

```sh
node scripts/combine-v2-reviewed-evidence.mjs validation/REVIEWED-NEW \
  validation/v2-engineering-base-release/evidence.json \
  validation/v2-engineering-evidence/proposed-metrics-final/evidence.json
node scripts/v2-readiness.mjs validation/REVIEWED-NEW/evidence.json
```

Current `validation/v2-engineering-reviewed-release-v2/evidence.json` yields **8/34**, `ready:false`, exit3. The original six source-current safety records remain intact. The two additional metrics are supported complete inventory186/186 and offline trust refusal120/120, with the exclusions and limitations above. No new product-behavior improvement is inferred from registering previously measured coverage. Combination controls7/7 and the earlier unregistered-input refusal are retained; missing approval, changed inputs/attachments, stale/source-mismatched data and changed expectations cannot become current evidence. Remaining gates still block2.0.

The v2reviewed combination additionally snapshots the exact authorizing catalogue and internal review record bytes inside its new output directory and binds their digests in every promoted record. This addresses peer review's provenance suggestion and lets later catalogue additions leave the historical authority snapshot intact. Prior v1proofs remain unchanged; current numerical outcomes are still8/34. Combination controls remain7/7.


## Reviewed risk/policy and mock-provider parity checkpoint

The current combined index is `validation/v2-engineering-reviewed-release-v3/evidence.json`: **11/34**, `ready:false`, expected exit3. Three additional bounded internal datasets were reviewed: source-backed risk33/33, policy36/36 with all468supporting observations required, and Jev bundle parity126/126 across seven mocked modes. Internal reviewer roles, exact source/input digests and limits are recorded in `ci/v2-readiness-v1/engineering-risk-policy-review-v1.json` and `engineering-jev-parity-review-v1.json`. This is not independent attack labelling, human usefulness review, broad privacy validation, or provider quality.

Risk primary payload attachment coverage was strengthened after peer review: both latest v4records bind all966retained files, including36comparison files, plus126other proof inputs. A copied-artifact promotion test accepts valid data and rejects changed/deleted comparison files before output (3/3). Jev v3binds all24compiler inputs and replays the full independent126-case check, including378terminal and420artifact decision reasons. Root independently replayed both compilers; all five indexed proof/index files were byte-identical to their originals, preserving original observation/expiry windows. Original proposed variants and diagnosed setup gaps remain retained.

The baseline also passes the42-case Jev bundle matrix. This proves expanded mode/branch coverage without asserting a new bundle protection gain. The separately frozen29generic privacy regressions still demonstrate their specific22/29→29/29 fix; they do not establish the unregistered broad privacy gate. The new risk cases use twelve scenarios with shared credential lineage; repeats do not become independent attack specimens. Ownership/provenance remain explicitly unavailable.
