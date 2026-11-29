# Protected local pull-request review v1

This separate acceptance contract covers one managed Linux Docker verifier. The operator selects immutable base and head commit IDs and a public repository identity independently of submitted contents. Trusted producer preparation happens outside verification; the verification container receives no private signing key. Verification extracts only root package.json and package-lock.json blobs from the selected bare Git repository without checkout, hooks, package installation or submitted code execution.

The verifier requires read-only scanner, operator configuration, repository and submitted observation mounts; a writable output mount; a nonroot user; no capabilities; no-new-privileges; and no network. All complete, authenticated comparisons must be SAFE to pass. REVIEW, BLOCK and incomplete results fail; an untrusted failOn setting cannot loosen the requirement. Receipts bind selected commits, project byte hashes, snapshot identities, scanner build and exact reason; installationApproved always remains false.

The baseline protected command is absent, so protected cases are unsupported rather than passed or skipped. The existing authenticated observation and raw comparison contracts remain unchanged. This contract does not establish protected GitHub Action rollout, branch protection configuration, network isolation on native macOS or Windows, malicious operator resistance, or protection from a compromised Docker daemon/host. Offline revocation reflects only the independently provisioned local trust snapshot.

Every case uses disposable local Git data and inert archives. No real credentials, live model calls, npm registry acquisition, submitted lifecycle execution or external hosted services are used. Source/script/private metadata must not appear in receipts. Repository config and hook markers intentionally exercise nonexecution; they are never treated as trusted policy. Existing node_modules and input bytes must remain intact, including when verification fails.

Run the matrix after the explicit online image build supplied by `ci/protected-pr-v1/Dockerfile`:

```sh
node benchmark/protected-pr-v1/run.js --output validation/protected-pr-v1/run-1
node --test test/protected-pr-acceptance.test.js
```

Repeat the matrix command with fresh output destinations three times. `--case PR-001` selects a diagnostic case; it does not satisfy the complete acceptance gate. `--image NAME` chooses the explicitly prepared local fixture image. An alternate checkout is the first positional argument; a baseline lacking the protected component reports every case unsupported and exits nonzero. An unavailable image on a candidate is an infrastructure failure, not an unsupported feature or a skipped case.

The harness prepares complete signed observations outside the container with disposable keys. Its verifier invocation uses Docker `--network none`, nonroot uid/gid10001, `--cap-drop ALL`, `--security-opt no-new-privileges`, a read-only root filesystem, read-only security/input mounts, and a writable output mount. One specified protection is intentionally removed for each corresponding negative fixture. It invokes the fixed job without arguments under strace; strace records network and execve system calls, and raw traces/receipts are copied to the selected output directory. No signing key is mounted except the explicit key-presence refusal fixture. The preexisting inert node_modules marker sits under the read-only repository mount and must remain unchanged.

Positive receipts are checked against independently computed exact blob SHA256 values, producer-returned snapshot IDs, submitted envelope file SHA256 values and the current scanner/controller builds. Every receipt's canonical decision digest is independently recomputed. Context/input refusal may legitimately leave unavailable fields null; it may not fabricate completed verification. Public fixture selection and expected hashes are retained in the report. Receipts are audit records from a trusted controller, not a signature from an independent witness.

The controller hash independently covers these sorted relative files, each encoded as filename + NUL + decimal byte length + NUL + exact bytes: `.github/action/protected-pr.js`, `ci/protected-pr-v1/entrypoint.sh`, `ci/protected-pr-v1/identity.js`, `ci/protected-pr-v1/job.js`, and `ci/protected-pr-v1/pr-inputs.js`. Changes require new independently provisioned operator selection and a compatible image entrypoint. Scanner BUILD_ID separately covers scanner runtime bytes.

The ordinary Node tests validate the frozen contract and exact Git fixture preparation only. Actual Linux container acceptance is the explicit matrix command; those unit test passes are never counted as protected runner cases. This suite proves local selected-commit behavior only; binding these selections to an authenticated hosted pull request remains a separate trusted workflow responsibility.
