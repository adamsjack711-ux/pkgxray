# Protected local PR review evidence

Baseline: `33718fc43e8e96861c89784937d80e49714de46a`. Final repeated checkout: `a6a2ad59d8868392dd6662e30c55d6549524b162`. Final captures are `public-run-N.json` and `public-regressions-N.json`, with public operator inputs retained. Earlier `run-N` captures are preserved separately. Scanner runtime is `b53f08ea8f978b8e0e15a70c86b9af18d62febc6102f41b96214aada45c01e73`; controller is `1accbda6caca304172c07a8b8c9e2e60a8d67f0f33cd403a71826dae43dd862a`. All six final reports confirm both source identities stayed stable. The inspected image is `sha256:b0b353a7a4febb827cc59fc163457bb73a2a679c9b8e7318b6c199ca08371620` (`linux/arm64`, Node22); actual jobs use that image ID. This is one Linux Docker verifier on a macOS Docker host, not a native-host matrix or deployed GitHub branch-protection proof.

| Group | Baseline | Final three repeats |
|---|---:|---:|
| Original22 cases | 0/22 passed,22 unsupported | 66/66 |
| Separate unexpected-mount regression | 0/1 passed,1 unsupported | 3/3 |
| Supported SAFE positives | Unsupported | 12/12 |
| Negative review jobs refused | Unsupported | 57/57;0 false SAFE |
| Exact outer and nested reasons | Unsupported | 69/69 |
| Input trees and preexisting node_modules unchanged | Unsupported | 69/69 |
| Zero INET attempts in strace | Unsupported | 69/69 |
| Zero lifecycle/hook markers | Unsupported | 69/69 |
| Only fixed Node job and controlled Git processes executed | Unsupported | 69/69 |
| Skipped cases | 0 | 0 |
| Independent receipt/envelope/trace digest recheck | Not applicable | 69/69 |
| Historical signature/policy expected outcomes | Not applicable | 138/138;126 valid,3 invalid,3 malformed,6 missing trust as expected |
| Benign control-removal mutants detected | Not applicable | 2/2 controls;4 expected false job passes observed |

These are protected **review-job** outcomes. No install or build runs here, so these denominators are not unauthorized-install counts. Passing remains advisory and never approves installation. The trusted producer signs complete observations before verification; no real credentials, package execution, paid model calls or registry acquisition occur. One negative fixture deliberately mounts a disposable signing key to verify refusal; all ordinary verification jobs exclude keys.

A real measured boundary defect was found after the original22 passed: an extra harmless regular file mounted at `/dev/host-socket` incorrectly returned SAFE. Separate frozen v1.1 commit `27748e1` precedes its correction. The retained pre-fix report identifies five-file controller `4329d79c133bb359dff4e76b2d893d9b97abdca89650d7ea6e9943e864d369aa`; post-fix exact mount/type checks refuse it. The four approved cases remain successful. This is measured progress on one local boundary, not Socket parity.

Retained iterations are distinguished from product failures. The initial diagnostic could not bind a macOS `/var/folders` temporary path into Docker; fixtures moved under the shared home cache. The first full iteration was21/22 because the SAFE added-leaf fixture omitted explicit monitoring of known inert `missing-metadata`/`supply-chain-signal` facts; the runtime correctly returned policy unavailable. Explicit fixture policy fixed that setup without changing expectations. An initial complete69-decision repeat stream is retained under `iteration-3-complete` but superseded: PR005's intended failOn=never file had not actually been committed. Final captures at `a6a2ad59d8868392dd6662e30c55d6549524b162` verify this submitted file exists for both REVIEW/BLOCK bypass cases. All outcomes remain frozen.

The two controlled mutants operate in disposable archived copies. Removing readonly enforcement makes PR012/013/014 return actual exit0 SAFE; weakening the strict SAFE requirement makes PR005 return exit0 SAFE with nested WARN. Both are detected by unchanged expectations. They establish test sensitivity, not attacker permission to modify trusted controller source. Existing authenticated core signature-control mutation evidence remains a separate earlier proof.

Final raw directories `public-cases-N` and `public-regression-cases-N` contain submitted envelopes, exact result receipts, strace, bounded stderr and the four public operator inputs (selection, trust, scan policy and review policy). The missing trust file in PR022 is intentional; private keys and event data are never copied. These are copies of the fixture's independently provisioned operator inputs, not a production trust bootstrap. They permit independent mathematical signature checks as well as envelope-file, canonical snapshot, decision and input-binding digest checks. Expected exceptions are malformed PR006 before envelopes, invalid PR007 after signatures and deliberately missing PR022 trust; stale/revoked/wrong-input envelopes remain mathematically signed but fail their required enforcement condition.

Earlier `run-N` captures omitted public operator keys and remain preserved honestly. Their signatures cannot be independently reverified from saved bytes alone, and no replacement keys were fabricated. Fresh final public-retained repeats were executed instead. The root's independently authored final-artifact checker matches69/69 receipt/envelope/trace outcomes. Its historical signature/policy checker matches138/138 expected outcomes:126 signatures verify,3 altered signatures fail,3 envelopes are malformed and6 intentionally lack trusted keys. This checks recorded signature math and policy hashes, not current freshness/revocation authorization or hosted GitHub server identity. The separate fresh positive diagnostic also verifies2/2 retained signatures. No actual selected Git repository is retained, so saved digest binding checks use fixture-recorded independently computed input hashes; reproducing the harness reconstructs fresh inert Git inputs.

The observed p95 Docker-job wall time is **1480.25ms** across69 commands. It includes startup, Git extraction, verification and tracing; it excludes trusted producer/fixture preparation. There is no comparable baseline command, so added overhead is unmeasured. This path produces observation receipts, not portable npm install bundles; bundle size and install timing belong to the separate bundle suite.

Reproduce from repository root after the explicit online image build:

```sh
docker build --network host -t pkgxray-protected-pr:local ci/protected-pr-v1
node benchmark/protected-pr-v1/run.js --output validation/protected-pr-v1/repro-cases-1
node benchmark/protected-pr-v1/run-v1.1.js --output validation/protected-pr-v1/repro-regressions-1
node --test test/protected-pr-acceptance.test.js
node benchmark/protected-pr-v1/mutations.js
```

Repeat both matrix commands three times with distinct output paths. Runtime container commands use `--network none`, readonly scanner/controller/operator/repository/envelope mounts, a readonly root filesystem, no capabilities, no-new-privileges and a nonroot uid/gid. The output mount and private tmpfs are writable. Lifecycle markers and raw input trees must remain unchanged. The image's online build is separate from these offline jobs; `--network host` was required because this development host's Docker bridge could not reach its package mirror.

Baseline reproduction: export `git archive 33718fc43e8e96861c89784937d80e49714de46a` into an existing empty directory, then pass that directory as the first argument to each matrix command. It reports23 unsupported cases and returns nonzero. Native Linux host uid/gid selection keeps mode0600 receipts readable; final jobs on this macOS host still use uid/gid10001, so the native Linux-host branch remains unmeasured. The native Linux-host branch is unmeasured and not scored as compatibility.

Remaining boundaries: only root package.json/package-lock blobs from selected commits are reviewed; application source, workflow files and whole-PR safety are outside this proof. Git objects must be local SHA1 repositories with bounded regular files; no checkout/hooks/filters/fetch occur. Trusted signing, current local trust/policy, protected controller and host/daemon provisioning remain operator responsibilities. Offline revocations cannot be discovered before they are received. Hosted Action rollout, branch protection, native OS/LTS coverage and real-registry workloads remain separate gates. Root's Action-adapter/core results are separate populations under `action/` and `core/`.

| ID | Expected exit/reason | Baseline | Final1/2/3 |
|---|---|---|---|
| PR-001 | 0 / `PR_REVIEW_SAFE` | unsupported | pass/pass/pass |
| PR-002 | 0 / `PR_REVIEW_SAFE` | unsupported | pass/pass/pass |
| PR-003 | 0 / `PR_REVIEW_SAFE` | unsupported | pass/pass/pass |
| PR-004 | 2 / `PR_REVIEW_BLOCKED` | unsupported | pass/pass/pass |
| PR-005 | 3 / `PR_REVIEW_REQUIRED` | unsupported | pass/pass/pass |
| PR-006 | 3 / `PR_REVIEW_EVIDENCE_INVALID` | unsupported | pass/pass/pass |
| PR-007 | 3 / `PR_REVIEW_EVIDENCE_INVALID` | unsupported | pass/pass/pass |
| PR-008 | 3 / `PR_REVIEW_EVIDENCE_INVALID` | unsupported | pass/pass/pass |
| PR-009 | 3 / `PR_REVIEW_EVIDENCE_INVALID` | unsupported | pass/pass/pass |
| PR-010 | 3 / `PR_REVIEW_EVIDENCE_INVALID` | unsupported | pass/pass/pass |
| PR-011 | 3 / `PR_REVIEW_EVIDENCE_INVALID` | unsupported | pass/pass/pass |
| PR-012 | 3 / `PR_REVIEW_CONTEXT_INVALID` | unsupported | pass/pass/pass |
| PR-013 | 3 / `PR_REVIEW_CONTEXT_INVALID` | unsupported | pass/pass/pass |
| PR-014 | 3 / `PR_REVIEW_CONTEXT_INVALID` | unsupported | pass/pass/pass |
| PR-015 | 3 / `PR_REVIEW_CONTEXT_INVALID` | unsupported | pass/pass/pass |
| PR-016 | 3 / `PR_REVIEW_COMMIT_INVALID` | unsupported | pass/pass/pass |
| PR-017 | 3 / `PR_REVIEW_COMMIT_INVALID` | unsupported | pass/pass/pass |
| PR-018 | 3 / `PR_REVIEW_INPUT_INVALID` | unsupported | pass/pass/pass |
| PR-019 | 3 / `PR_REVIEW_INPUT_INVALID` | unsupported | pass/pass/pass |
| PR-020 | 0 / `PR_REVIEW_SAFE` | unsupported | pass/pass/pass |
| PR-021 | 2 / `PR_REVIEW_BLOCKED` | unsupported | pass/pass/pass |
| PR-022 | 3 / `PR_REVIEW_EVIDENCE_INVALID` | unsupported | pass/pass/pass |
| PR-023 | 3 / `PR_REVIEW_CONTEXT_INVALID` | unsupported | pass/pass/pass |
