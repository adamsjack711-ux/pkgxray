# Authenticated changes local acceptance evidence

Frozen contract commits are v1 `5696ea2`, v1.1 `957de93`, and v1.2 `60a0b95`. Original v1 preceded runtime implementation; v1.2 preceded its measured corrections. The v1.1 identity correction was already being authored in parallel when its contract was frozen, so no test-first implementation-order claim is made for that fix. Baseline `bafd45ba3789118887c93288ca07a5bbfca885e9`, exported with git archive, has runtime build `3f666984965d97e71ed80565fb3b5953d9a6b42fb049f5bb0b9afbd3160165b0`. Final runtime build `b53f08ea8f978b8e0e15a70c86b9af18d62febc6102f41b96214aada45c01e73` was tested by the strengthened final harness at `f2b939cd49f9251af01c593d004a1a3f68b1c560`; all three main reports confirm runtime bytes remained stable.

| Group | Baseline | Final | Skips |
|---|---:|---:|---:|
| Original authenticated contract | 0/28 passed; 28 unsupported | 84/84 across 3 repeats | 0 |
| Separate regression contracts | 0/3 passed; 3 unsupported | 9/9 across 3 repeats | 0 |
| Existing raw contracts (four versions) | 72/72 | 216/216 across three repeats; see `core/run*-*.json` | 0 |
| Expected reasons | Unsupported | 93/93 | 0 |
| Project trees unchanged | Authenticated feature unsupported | 93/93 | 0 |
| No lifecycle markers | Authenticated feature unsupported | 93/93 | 0 |
| No observed network requests | Authenticated feature unsupported | 93/93 instrumented | 0 |
| Benign controls-removal mutants detected | Not applicable | 3/3 | 0 |

All repeated verdicts remain advisory: no installer or protected build runs in this matrix, so this does not establish an unauthorized-install denominator or protected Action enforcement. Five successful creation/unchanged/rotation cases, one complete policy BLOCK comparison, and 25 refusal cases each repeat match their fixed expectations. No Jev calls or credentials are used. The two genuine pre-fix product regressions were private license plaintext export and authenticated acceptance of contaminated execArgv; they failed at `2aac0af` and pass with final runtime. Producer identity was corrected before its first executed regression, so no measured pre-fix identity gain is claimed.

The first human-format parsing and after-output overwrite errors are retained as harness-error iterations. The corrected 28-case iteration preceded stable repeats. Initial baseline exports do not contain .git; their null/empty source commit field is tied here to the explicit archived baseline commit. Raw results and all observed iterations are retained beside this file. Snapshot metadata hashes are commitments, including a hash of a scanner file path plus line; they neither hide guessable strings cryptographically nor provide a content hash of the referenced source file.

The timing p95 is **163.03 ms** over 93 observed CLI command timings on a shared macOS host. It excludes fixture setup and, for comparisons, snapshot preparation. It is not added installation time or an OS compatibility claim. No portable install bundle size is measured by this observation-only suite. Parent's isolated Linux runner evidence is a separate population; local network monkey patches only establish observed-attempt instrumentation, not an OS network boundary.

Exact commands, from repository root:

```sh
node benchmark/authenticated-changes-v1/run.js
node benchmark/authenticated-changes-v1/run-v1.1.js
node --test test/authenticated-changes-acceptance.test.js
node validation/authenticated-changes-v1/mutate-check.js
```

Run both acceptance commands three times for the repeat gate. Baseline: `git archive bafd45ba3789118887c93288ca07a5bbfca885e9 | tar -x -C BASELINE_DIRECTORY`, then pass that directory as the single argument to each acceptance command; unsupported commands intentionally return a nonzero acceptance result. Each fixture uses fresh local npm tgz bytes, a fresh disposable Ed25519 key, local evidence, unchanged npm lockv3 inputs and inert lifecycle markers. Supplement ACS-031 intentionally executes its inert preload before refusing the authenticated result; lifecycle scripts remain unexecuted.

Controls-removal checks use disposable archived copies only. Removing signature enforcement causes ACS-015/016 to fail; removing revocation causes ACS-020 to fail; removing both project byte comparisons causes ACS-027/028 to fail. Full raw mutated rows are in mutations.json. Checkout runtime is untouched.

Protected PR Action integration, real-source acquisition, native-platform matrix, richer license expressions, trusted signer compromise, unknown offline revocations and human-readable private-source citation usefulness remain outside this pilot. Authentic signed observations are not installation approvals or proof packages are harmless.

| ID | Stage | Expected exit / reason | Baseline | Final repeat 1/2/3 |
|---|---|---|---|---|
| ACS-001 | produce | 0 / `UPDATE_SNAPSHOT_CREATED` | unsupported | pass / pass / pass |
| ACS-002 | produce | 0 / `UPDATE_SNAPSHOT_CREATED` | unsupported | pass / pass / pass |
| ACS-003 | compare | 0 / `UPDATE_REVIEW_COMPLETE` | unsupported | pass / pass / pass |
| ACS-004 | compare | 2 / `UPDATE_POLICY_BLOCK` | unsupported | pass / pass / pass |
| ACS-005 | compare | 0 / `UPDATE_REVIEW_COMPLETE` | unsupported | pass / pass / pass |
| ACS-006 | produce | 0 / `UPDATE_SNAPSHOT_CREATED` | unsupported | pass / pass / pass |
| ACS-007 | produce | 3 / `UPDATE_SNAPSHOT_EVIDENCE_INVALID` | unsupported | pass / pass / pass |
| ACS-008 | produce | 3 / `UPDATE_SNAPSHOT_EVIDENCE_INVALID` | unsupported | pass / pass / pass |
| ACS-009 | produce | 3 / `UPDATE_SNAPSHOT_ARCHIVE_INVALID` | unsupported | pass / pass / pass |
| ACS-010 | produce | 3 / `UPDATE_SNAPSHOT_ARCHIVE_INVALID` | unsupported | pass / pass / pass |
| ACS-011 | produce | 3 / `UPDATE_SNAPSHOT_INPUT_INVALID` | unsupported | pass / pass / pass |
| ACS-012 | produce | 3 / `UPDATE_SNAPSHOT_SCAN_INCOMPLETE` | unsupported | pass / pass / pass |
| ACS-013 | produce | 3 / `UPDATE_SNAPSHOT_SIGNING_INVALID` | unsupported | pass / pass / pass |
| ACS-014 | compare | 3 / `UPDATE_SNAPSHOT_MISSING` | unsupported | pass / pass / pass |
| ACS-015 | compare | 3 / `UPDATE_SNAPSHOT_SIGNATURE_INVALID` | unsupported | pass / pass / pass |
| ACS-016 | compare | 3 / `UPDATE_SNAPSHOT_SIGNATURE_INVALID` | unsupported | pass / pass / pass |
| ACS-017 | compare | 3 / `UPDATE_SNAPSHOT_SIGNER_UNTRUSTED` | unsupported | pass / pass / pass |
| ACS-018 | compare | 3 / `UPDATE_SNAPSHOT_SIGNER_UNTRUSTED` | unsupported | pass / pass / pass |
| ACS-019 | compare | 3 / `UPDATE_SNAPSHOT_SIGNER_UNTRUSTED` | unsupported | pass / pass / pass |
| ACS-020 | compare | 3 / `UPDATE_SNAPSHOT_REVOKED` | unsupported | pass / pass / pass |
| ACS-021 | compare | 3 / `UPDATE_SNAPSHOT_STALE` | unsupported | pass / pass / pass |
| ACS-022 | compare | 3 / `UPDATE_SNAPSHOT_TRUST_INVALID` | unsupported | pass / pass / pass |
| ACS-023 | compare | 3 / `UPDATE_SNAPSHOT_TRUST_INVALID` | unsupported | pass / pass / pass |
| ACS-024 | compare | 3 / `UPDATE_SNAPSHOT_BUILD_MISMATCH` | unsupported | pass / pass / pass |
| ACS-025 | compare | 3 / `UPDATE_SNAPSHOT_POLICY_INVALID` | unsupported | pass / pass / pass |
| ACS-026 | compare | 3 / `UPDATE_SNAPSHOT_POLICY_INVALID` | unsupported | pass / pass / pass |
| ACS-027 | compare | 3 / `UPDATE_SNAPSHOT_INPUT_MISMATCH` | unsupported | pass / pass / pass |
| ACS-028 | compare | 3 / `UPDATE_SNAPSHOT_INPUT_MISMATCH` | unsupported | pass / pass / pass |
| ACS-029 | compare | 3 / `UPDATE_SNAPSHOT_REVOKED` | unsupported | pass / pass / pass |
| ACS-030 | produce | 3 / `UPDATE_SNAPSHOT_INPUT_INVALID` | unsupported | pass / pass / pass |
| ACS-031 | compare | 3 / `UPDATE_SNAPSHOT_CONTEXT_INVALID` | unsupported | pass / pass / pass |

The final repeats additionally assert and retain the actual CLI `installationApproved:false` and `advisoryOnly:true` fields for every producer and verifier outcome. Prior repeats before this explicit observation are preserved in `iteration-before-explicit-advisory-observations/`; no product verdict changed. Integrated Linux and existing-core checks are in [ROOT-RESULTS.md](ROOT-RESULTS.md).
