# Required-peer compatibility acceptance v1 (frozen before implementation)

This separate contract extends the unchanged 84-case v1/v2 suite. It enables
required peer graph validation only when the independently provisioned policy
explicitly declares `dependencyModel: "npm-required-peers-v1"`. Existing defaults
continue refusing peers. The capability is bound into signed policy identity.

`matrix-v1.json` freezes each stage, fixture kind, cold/warm setup, mutation,
expected exit/reason, installed-tree outcome, lifecycle/build markers and network
boundary. The suite uses inert original fixture packages plus inert host peers,
local HTTPS registry, ephemeral keys, protected trust/policy, scripts-disabled
staging, byte inventories and safe promotion. Jev stays off.

Before each case: start with a previous-install marker; provision full exact
lock artifact evidence; warm cases contain integrity-verified archive cache.
Online preparation may fetch only exact allowed lockfile archives. Offline
verify/install/build receive no private signing key, no network, an independently
mounted policy/trust store and a read-only scanner. A negative case must preserve
the previous tree and invoke no build or lifecycle marker.

Positive required peers include root, transitive, scoped, nested sibling-context
and cyclic graphs. Missing/incompatible/shadowed/private-child peers must not
trigger resolution, fetching or a new unapproved install. Tarball/lock peer maps
must agree. Optional peers, workspace inputs and OS/CPU conditional artifacts
remain unsupported. Capability removal/change invalidates existing proof;
manifest tampering, missing/altered archives and revoked approvals remain denied.

Run the same command with a fresh label on baseline and candidate. Baseline
unsupported positives are reported as unsupported, never passed or skipped.
Native macOS/Windows and the full 12-cell portability matrix are not established
by this Linux suite. No real credentials, paid APIs or malware execution.

## Enable the required-peer capability

Add `"dependencyModel": "npm-required-peers-v1"` to the independently provisioned
policy, then prepare a fresh bundle with the existing CLI. The model contributes
to policy content identity and is included in the signed bundle body. Removing
or changing it invalidates the previous proof. Unknown model identifiers fail
closed. Omission keeps the original peer-refusal behavior.

Every required peer must already be locked as an allowed-registry exact archive.
Resolution checks the consuming package's parent context, refuses a private
child as a peer, and never falls through an incompatible nearest locked peer.
Root dependencies, development dependencies and required peers define a bounded
reachable graph; unrelated orphan lock entries are rejected before acquisition.
The graph has at most 1,000 packages (existing installer bound) and 20,000 edges.
Tarball dependency and required-peer declarations must match lock metadata.
Optional-peer metadata, workspace and conditional-platform layouts remain refused.

Independent review added the separately frozen `regressions-v1.1.json`: an orphan
locked package must fail DEPENDENCY_SET_MISMATCH without any registry request.
Neither the original 84 cases nor the initial 29 compatibility cases changed.

```sh
# Original exact source baseline; unsupported cases are reported explicitly.
PKGXRAY_SOURCE_COMMIT=b536a89 python3 ci/npm-bundle-compat-v1/run.py baseline-new-label
# Current candidate, all 30 compatibility cases.
python3 ci/npm-bundle-compat-v1/run.py candidate-new-label
PKGXRAY_COMPAT_RECHECK_OUTPUT=validation/v2-bundle-portability/recheck-new-label.json \
  python3 ci/npm-bundle-compat-v1/recheck.py candidate-new-label
# Unchanged 84-case regression suite.
PKGXRAY_BUNDLE_V2=all python3 ci/npm-bundle-v1/run-candidate.py regression-new-label
# A mutant should fail its selected expected outcome (exit 1).
PKGXRAY_COMPAT_MUTANT=closure python3 ci/npm-bundle-compat-v1/run.py mutant-new-label
```

The separate frozen `timing-v1.json` workload is selected with
`PKGXRAY_COMPAT_TIMING=1`. It runs 12 ordinary three-package offline installs,
never peer-feature acceptance; compare baseline and candidate sequentially.
Small fixture timing is not the 100-dependency/100-pair 2.0 performance gate.
