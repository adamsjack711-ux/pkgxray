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
