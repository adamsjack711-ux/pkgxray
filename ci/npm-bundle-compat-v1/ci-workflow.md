# Managed Linux acceptance workflow

`.github/workflows/v2-npm-acceptance.yml` runs the frozen 84-case bundle/range
contract and frozen 30-case required-peer/closure contract three times on one
GitHub-hosted Ubuntu Docker runner. Expected total: **342/342**, **0 skipped**,
**159/159 approved outcomes**, **0/183 unauthorized negative outcomes**,
**342/342 expected command/advisory reasons**, **204/204 offline cases without
network attempts**, **0 lifecycle markers**.

This is the one-Linux/Node22 pilot. The job records `process.platform`, actual
architecture and exact image identity; it does not claim the native 12-cell
Linux/macOS/Windows × two-Node × cache matrix. A successful hosted run must be
observed before calling this CI gate established.

## Execution boundary

- Trigger manually using `workflow_dispatch` or from a PR changing relevant
  source, CLI, bundle-suite or workflow paths. No release/publication trigger.
- Permissions are `contents: read`; checkout sets `persist-credentials: false`.
  No secrets, API keys, signups, publishing or deployments are used.
- The explicit online build step uses the existing pinned Node-base Dockerfile
  and installs fixture tools. It records the resulting image ID; apt packages
  are not separately frozen and may change between fresh builds.
- The existing controllers generate only inert fixture archives and ephemeral
  test keys. Online preparation is confined to an internal fixture-registry
  bridge. Protected verification/install/build keep the existing `--network none`,
  read-only mounts, zero effective capabilities, independent policy/trust and
  scripts-disabled staging. No isolation control is relaxed by this workflow.
- Jev is disabled in normal processing. Existing explicit Jev acceptance cases
  retain their deterministic mocks and fixture-only credentials. No live AI call.

Each suite reports every case. The shell deliberately collects all repetitions
when a suite returns nonzero, then fails the step. There is no
`continue-on-error`; a failed acceptance command cannot produce a green job.
Independent checks and artifact upload use `if: always()` so failure evidence is
retained. Every raw report must match the checkout’s computed `src/artifact.BUILD_ID`.
Each checker must supply exact sourceSnapshots binding its 3/3/6 input report
paths and SHA-256 of current raw report bytes to that runtime. Every independent
case row must be present with boolean `passed: true` and `skipped: false`;
network/audit check maps must contain only boolean true values. Unknown or
truthy substitutes such as strings and numbers are refused.

Missing reports/checkers, wrong source/build identity, missing or extra
cases, changed expectations, reused/mismatched workspaces, incorrect denominators, skipped cases and failed
independent checks all fail the exact-count gate.

The job has a 30-minute ceiling, with bounded image/acceptance/recheck steps to
leave time for diagnostic upload. A runner timeout remains a failed/unmeasured
run, never a successful partial suite.

## Independent checks and evidence

The job requires all three existing checkers:

1. `ci/npm-bundle-v1/recheck-results.py`: original 252-case network/audit/marker
   checks across the three frozen runs.
2. `ci/npm-bundle-compat-v1/recheck.py`: peer 90-case network/audit, artifact
   decision multiplicities and archive-to-installed-file checks.
3. Root-owned `ci/npm-bundle-v1/recheck-artifacts-v2.py`: all 342 cases checked
   directly from retained source snapshots, signatures, archive/lock integrity
   and full installed bytes, without trusting the reported `passed` fields. Expected direct-byte denominators
   are 66 installed-tree cases and 276 previous-install cases, across six distinct
   retained source workspaces.

The third checker is intentionally referenced, not copied into another
implementation. Integrate the root's standalone helper before pushing this
workflow. Its absence fails the job; it is not an optional skipped check.

The artifact includes fresh report JSON, logs, exact image/runtime information,
summary and retained inert scanner/workspaces needed to inspect filesystem and
network evidence. Hidden fixture install receipts are included. Every
`signing.key` and `server.key` is excluded, including ephemeral fixture keys.
No real credential store is mounted or uploaded.

`workRoot` fields retain the original runner paths. After downloading an
artifact, keep original reports intact and make local report copies that rebase
`workRoot` to the downloaded retained workspaces before re-running an independent
checker. The same files and snapshot identities must remain unchanged; do not
rewrite their pass/fail fields. Keys required for verification are public keys
in retained trust documents, not the excluded private keys.

The job does not modify branch protection. Before 2.0, maintainers must decide
which reviewed acceptance check is required for merges and observe its run on
the integrated candidate. Passing this one-runner workflow cannot clear unrelated
accuracy, real-user, performance or cross-platform readiness gates.

The summary also requires every stage-specific mandatory check key; an omitted
network, lifecycle, filesystem, runtime or artifact-decision check is a failure,
even when all remaining supplied check values are true.
