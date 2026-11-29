# Pilot inventory before implementation

Baseline source: `f153d56b6d109ded6a4a0c0dfdecb0b124f26b34`. Historical runner
contract: commit `b7a59b1`, SHA-256 recorded beside the unchanged contract.

Already working: `src/install.js` validates npm lockfile v2/v3, scans every locked
archive (including transitives), requires byte/build/policy-bound schema-v2
approvals, rechecks integrity, stages npm offline with scripts disabled, verifies
installed file hashes, rechecks project inputs/policy and promotes with rollback.
`src/quarantine.js` provides bounded acquisition, integrity verification, safe
archive extraction and static evidence. `src/review.js` binds explicit choices
to artifact, policy, scanner, evidence and action. `src/recheck.js` tracks changed
evidence and incomplete results. Canary remains explicitly opted in, confined,
and unable to clear a package. Jev is optional advisory and cannot affect install
authorization; completed checks and the remaining saturated-selection gap are
recorded under `validation/jev-generalization-2026-11-28/`.

In progress before this brief: only the historical 27-case managed-runner
contract was frozen. No runner gate had been implemented. That contract stays
unchanged and its online-gate baseline is measured separately; it is not silently
reinterpreted as an offline bundle contract.

Missing: portable signed bundle format; independent signer trust and revocation;
expiry and locally fresh policy checks; offline receipt reuse; protected build
entrypoint requiring a bundle; structured bundle decisions; reproducible Linux
fixture runner; baseline/candidate acceptance reporting and negative controls.
The existing Jev classifier needs a separate citation-bound explanation adapter
with local redaction and repeatable labelled mock evaluation. Existing scanner
explanations are the explanation baseline, not an empty response.

Pilot scope: npm package-lock version 3 only; fixed ordinary registry dependency
trees. Workspaces, aliases, links, Git/file dependencies, bundled packages,
unsupported optional/platform cases and other package managers fail closed.
No account, subscription, required hosted service or registry proxy. Required
vulnerability evidence can be an explicitly supplied, current local snapshot;
its quality and freshness are operator trust assumptions. Online acquisition is
an explicit preparation step. Offline builds use only bundled verified archives.

Signers are local operators possessing an authorized private key. Builders obtain
public keys, policy and revocation data independently through protected local
configuration. An offline builder cannot learn an unseen revocation. If required
local trust or policy data is absent or expired, verification must fail closed.
Proof is of approved inputs for configured builds, not package harmlessness or
unrestricted enforcement over a host administrator.

## Implemented pilot follow-up

The bundle prototype, fixed protected entrypoint, independent trust/policy and
local evidence path, redacted Jev adapter and acceptance harness now exist. See
`validation/npm-bundle-pilot-v1/RESULTS.md` for measured final results, the complete
case matrix, exact commits, reproduction commands and remaining scope limits.
The missing list above records the pre-implementation inventory, not current status.
