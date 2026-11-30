# Workspace CLI wiring (local development prototype)

This branch adds an explicit cooperating-developer path for signed npm workspace bundles. It is not a protected Linux runner release. The original 606-case acceptance contract remains unchanged and has not been run through a complete protected CLI. The Linux private-stage eight-case campaign is also pending. Historical release proofs belong to their original scanner build IDs.

`pkgxray bundle stage PROJECT --bundle BUNDLE --policy POLICY --trust TRUST --stage NEW_DIRECTORY --audit AUDIT` invokes the existing verified offline workspace stage. The stage is private and unselected. Its receipt always says `installationApproved: false`. All required registry archives, including target-inactive optional archives, must remain approved and byte-bound. The runtime is pinned to the existing Linux arm64/glibc Node/npm profile. npm runs offline with lifecycle scripts disabled and a fresh private cache; this is not a host network sandbox.

For an explicitly cooperating developer, `bundle install` and `bundle build` accept `--workspace-config FILE`. The config must be a private, single-link regular file in a canonical owner-only directory, outside the project, bundle, state and work roots. All paths below are absolute. A separately provisioned, hash-pinned no-replace rename executable is required; the CLI never compiles or fetches it.

```json
{
  "schemaVersion": 1,
  "mode": "developer-in-place",
  "projectId": "<32 lowercase hex>",
  "project": "/absolute/project",
  "workRoot": "/absolute/private-work",
  "stateRoot": "/absolute/private-state",
  "broker": {
    "executable": "/absolute/pinned-rename-client",
    "sha256": "<64 lowercase hex>"
  },
  "source": { "rootMode": 448, "entries": {} },
  "expectedBundleSha256": "<independently selected bundle identity>"
}
```

`source` must be the complete exact `npm-generation.sourceSnapshot(project, ['node_modules', ...memberNodeModulesRoots])` result, not the empty example above. It binds first-party files and modes outside the dependency roots. Source symlinks, hard-linked regular files, unsupported graph inputs and ambiguous same-namespace bin command targets are refused. Distinct nested bin namespaces remain independent. Configure source, bundle identity and trust independently; a package cannot supply its own authorization callback.

The installer verifies the signed bundle, policy, current trust and all archives; verifies the whole selected source; creates and checks the private offline tree; and records a durable session and all-root journal. The journal callbacks close over the real verifier. Policy/trust changes, source changes or expired approval at transaction guards refuse or trigger rollback. After commit the installer checks the current proof and complete installed tree again. Builds additionally check the committed ledger, absence of pending recovery, source and current proof before dispatching the independently configured build command.

```sh
node bin/audit.js bundle install /absolute/project --bundle /absolute/bundle --policy /operator/policy.json --trust /operator/trust.json --workspace-config /operator/private/workspace.json --audit /operator/audit.jsonl
node bin/audit.js bundle build /absolute/project --bundle /absolute/bundle --policy /operator/policy.json --trust /operator/trust.json --workspace-config /operator/private/workspace.json --runner-config /operator/runner.json --audit /operator/audit.jsonl
node bin/audit.js bundle recover /absolute/project --bundle /absolute/bundle --policy /operator/policy.json --workspace-config /operator/private/workspace.json --transaction TRANSACTION_ID --audit /operator/audit.jsonl
```

Recovery reads the independently retained session and checks that the original writer process is no longer alive. Linux process start time distinguishes PID reuse. When process identity cannot be proved, recovery refuses. Recovery repairs storage only; it never grants installation or build authorization, including when it restores a previously committed tree. Do not edit the session to bypass a live writer. Pending or ambiguous recovery blocks subsequent build authorization.

This mode assumes a cooperating project owner and trusted state/configuration. It may expose mixed roots during promotion and cannot protect against a hostile owner modifying files between checks. It is not the immutable generation/selected-build boundary required by the protected runner contract. It also does not promise publication-time freshness under arbitrary scheduler pauses. `protected-complete-generation` requests explicitly refuse with `PROTECTED_PUBLICATION_UNAVAILABLE`. No arbitrary callback, chmod-only directory, timestamp before rename, or later build denial is treated as that missing guarantee.

The focused controls run with:

```sh
node --test test/npm-protected-wiring.test.js test/npm-composition-collision-tree.test.js test/npm-workspace-install.test.js test/npm-composition-proof.test.js test/bundle-cli.test.js
```

The transaction integration tests use real temporary files and journal/tree verification with explicitly mocked bundle proofs and a mocked native rename client. They execute no npm, package code, compiler, provider request or signature key generation. These are orchestration controls, not native Linux install evidence, signature-verification evidence or a full 606-case release claim. The copied guard-removal control is a sensitivity check, not another independent package specimen.
