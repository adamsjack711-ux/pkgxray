# Trusted preparation: retained local results

Candidate source tested: `d88cb95a41a1454a0528418d97bb441fad35bf3a`. Baseline: `1c5c6e68714674083f2c11a6e976fc90f5f5bf6a`. All three captures use fresh disposable inputs, keys and output directories. No push, publication, deployment, registry request or Jev call is part of this pilot.

|Measurement|Baseline|Candidate, three repeats|
|---|---|---|
|Full frozen matrix|0/20 passed; 20 unsupported|60/60 matched|
|Approved review success|Unsupported|9/9|
|Complete evidence preparations|Unsupported|15/15|
|Negative cases refused|Unsupported|51/51|
|Unauthorized review successes|Unmeasured|0/51|
|Expected audit reasons|Unsupported|75/75|
|Traces with no INET attempt|Unmeasured|75/75|
|Bounded process executions|Unmeasured|75/75|
|Input filesystem unchanged|Unsupported|60/60|
|No lifecycle marker|Unmeasured|60/60|
|Public-data privacy assertions|Unsupported|60/60|
|Skipped acceptance cases|0|0|

The baseline lacks the preparation command. This measures added supported automation, not a reduction from demonstrated baseline unauthorized installs. Three approved review cases and two complete BLOCK/WARN evidence preparations remain successful; the latter still fail the downstream required review as designed. No install or build occurs in this matrix. Existing installer/bundle evidence is separate.

## Full matrix

The [frozen contract](../../benchmark/trusted-preparation-v1/contract.json) specifies each stage, fixture, setup, exact command, expected exit/reason and filesystem/network outcomes. Actual receipts, assertions, tool traces and durations are in [baseline.json](baseline.json), [final-1.json](final-1.json), [final-2.json](final-2.json) and [final-3.json](final-3.json); matching `final-N-cases` directories retain public kits and traces.

|ID|Fixture|Expected preparation|Expected review|Baseline|Final 1 / 2 / 3|
|---|---|---|---|---|---|
|TP-001|direct|0: PREP_KIT_CREATED|0: PR_REVIEW_SAFE|Unsupported|PASS / PASS / PASS|
|TP-002|transitive|0: PREP_KIT_CREATED|0: PR_REVIEW_SAFE|Unsupported|PASS / PASS / PASS|
|TP-003|safe-change|0: PREP_KIT_CREATED|0: PR_REVIEW_SAFE|Unsupported|PASS / PASS / PASS|
|TP-004|policy-block|0: PREP_KIT_CREATED|2: PR_REVIEW_BLOCKED|Unsupported|PASS / PASS / PASS|
|TP-005|policy-warn|0: PREP_KIT_CREATED|3: PR_REVIEW_REQUIRED|Unsupported|PASS / PASS / PASS|
|TP-006|unknown-plan-field|3: PREP_PLAN_INVALID|Not run|Unsupported|PASS / PASS / PASS|
|TP-007|missing-commit|3: PREP_INPUT_INVALID|Not run|Unsupported|PASS / PASS / PASS|
|TP-008|missing-transitive-archive|3: PREP_ARTIFACT_INVALID|Not run|Unsupported|PASS / PASS / PASS|
|TP-009|corrupt-archive|3: PREP_ARTIFACT_INVALID|Not run|Unsupported|PASS / PASS / PASS|
|TP-010|after-corrupt-archive|3: PREP_ARTIFACT_INVALID|Not run|Unsupported|PASS / PASS / PASS|
|TP-011|missing-feed|3: PREP_EVIDENCE_INVALID|Not run|Unsupported|PASS / PASS / PASS|
|TP-012|stale-feed|3: PREP_EVIDENCE_INVALID|Not run|Unsupported|PASS / PASS / PASS|
|TP-013|cve-source-skipped|3: PREP_SCAN_INCOMPLETE|Not run|Unsupported|PASS / PASS / PASS|
|TP-014|unknown-signer|3: PREP_TRUST_INVALID|Not run|Unsupported|PASS / PASS / PASS|
|TP-015|key-mismatch|3: PREP_TRUST_INVALID|Not run|Unsupported|PASS / PASS / PASS|
|TP-016|private-pem-as-public|3: PREP_PUBLIC_INVALID|Not run|Unsupported|PASS / PASS / PASS|
|TP-017|unused-signer-private-field|3: PREP_PUBLIC_INVALID|Not run|Unsupported|PASS / PASS / PASS|
|TP-018|review-policy-secret|3: PREP_PUBLIC_INVALID|Not run|Unsupported|PASS / PASS / PASS|
|TP-019|existing-nonempty|3: PREP_OUTPUT_INVALID|Not run|Unsupported|PASS / PASS / PASS|
|TP-020|existing-empty|3: PREP_OUTPUT_INVALID|Not run|Unsupported|PASS / PASS / PASS|

## Timing and size

Preparation p95: **2357.96 ms** across 15 successful preparations; **2263.48 ms** across all 60 preparation invocations. Keyless review p95: **1325.41 ms**, n=15. These include Docker startup on this host. Baseline timing is unsupported; no added-install latency comparison is possible. The workload is tiny and does not satisfy the frozen 100-dependency performance gate.

Seven-file public review kit: **14674–22380 bytes**, p95 22380, n=15. This excludes dependency archives and is not the size of an installable dependency bundle.

## Improvements and failed iterations

- Initial Linux TP-001: 0/1 passed, 0 skips. macOS AppleDouble metadata in a fixture archive triggered the existing incomplete-scan refusal. Portable deterministic USTAR fixtures corrected the test input; scanner controls were unchanged. [Original result](iterations/linux-before-portable-fixture.json); [first successful result](iterations/linux-first-positive.json). Source inspection also corrected two container mount-relative imports before that run.
- TPR-001: an actual pre-fix preparation published after evidence expired during final cleanup. Frozen regression was 0/1 before the fix; final captures are 3/3 with PREP_TRUST_INVALID and no kit.
- TPR-002: changing the original trust file from active to revoked before the first inventory could export the earlier active copy. Frozen regression was 0/1 before the fix; final captures are 3/3 with PREP_INPUT_INVALID and no kit.
- Removed strict public-document gate: the unchanged TP-018 privacy expectation detected the weakened implementation, 1/1 mutants; unmodified control 1/1. [Final mutation report](public-gate-mutation-final.json). This is a host sensitivity check, not Linux confinement proof. Its first harness attempt exceeded a Git archive output buffer before any case; the archived report records this harness error.

The expiry and source-trust regressions use benign clock/filesystem hooks with actual inert preparation inputs; they are separate host regressions, not new Linux isolation cases. Their contracts are [v1.1](../../benchmark/trusted-preparation-v1/contract-v1.1.json) and [v1.2](../../benchmark/trusted-preparation-v1/contract-v1.2.json). Original failing logs are retained under `iterations/`.

## Reproduce locally

Build the two tool images explicitly before going offline; image build may fetch OS tooling. Actual cases run with network none. From the tested checkout:

```sh
docker build --network host -t pkgxray-trusted-preparation:local ci/trusted-preparation-v1
docker build --network host -t pkgxray-protected-pr:local ci/protected-pr-v1
node benchmark/trusted-preparation-v1/run.js --output /tmp/pkgxray-preparation-repro-cases > /tmp/pkgxray-preparation-repro.json
node --test test/trusted-preparation-*.test.js
node validation/trusted-preparation-v1/recheck-public-gate.js .
npm test
npm run lint
```

The harness pins each locally inspected image ID for execution. To reproduce against retained IDs, use `--producer-image` and `--verifier-image` with the IDs in [summary.json](summary.json). To repeat the matrix, run the same harness command three times with fresh output destinations. Exact image rebuilds depend on locally cached/tool-repository package state; retained image IDs identify the images actually tested.

## Independent retained-artifact recheck

The [independent checker report](independent-retained-v1.json) verified **60/60 cases, 15/15 public kits, 30/30 Ed25519 signatures, 105/105 public files and 75/75 process/network traces**, with zero skips or errors. It also checked 39 signed artifact declarations for internal consistency. Run `python3 ci/trusted-preparation-v1/recheck-retained-v1.py --node /opt/homebrew/bin/node validation/trusted-preparation-v1/final-1.json validation/trusted-preparation-v1/final-2.json validation/trusted-preparation-v1/final-3.json` on this Mac; use an independently trusted Node path on another host. It checks historical intervals at recorded receipt time, not present-day trust authorization. Original archive, feed, Git and negative-output bytes were deleted, so source immutability and prior-output preservation remain harness-attested.

## Existing checks and developer demo

The complete general suite passed **1,380/1,385**, with **0 failures and 5 existing optional/platform skips**; see [general-tests.log](general-tests.log). The final focused preparation suite passed **28/28**, zero skips; see [focused-final.log](focused-final.log). Lint passed ([log](lint.log)). General skips are the live registry proxy check, installed published README smoke, Windows-only rejection check and two historical Sigstore fixture checks; none is counted as an acceptance pass.

The [local developer demo](host-demo.json) prepared two transitive dependency observations through the host API and obtained PR_REVIEW_SAFE from a separate keyless Linux verifier. Reproduce it with `node benchmark/trusted-preparation-v1/demo.js`. Host request instrumentation is an observation, not an OS network sandbox. The managed Linux matrix is the separate confinement evidence.

## Remaining boundary

One managed Linux arm64 fixture runner and a separate local developer demo are covered. No hosted workflow, native OS/LTS/cache matrix, online acquisition automation, real-world precision/recall, independent user study, matched Socket comparison or general malicious-host resistance is proved. Invalid producer-boundary variants are covered by 11 focused unit checks, not a separately frozen actual-container negative boundary matrix. Retained Git objects/private feeds/keys are deliberately absent; exact selected input hashes are retained, so archived cryptographic rechecks cannot rerun original Git extraction. The seven-file kit has signed observations and an unsigned rehashable preparation receipt; copied trust is usable only through the trusted operator handoff. See [trust and publication assumptions](../../docs/trusted-preparation.md). The [readiness check](readiness-check.json) returned ready:false, 6/34, with expected exit3. No Socket-parity claim.
