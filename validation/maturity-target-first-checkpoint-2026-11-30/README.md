# First checkpoint toward the 10/10 maturity target

The [target criteria](../../docs/experimental/maturity-target.md) preserve the
existing five components and define evidence gaps prospectively. Current scores
remain Actions **5/10** and Cargo/Rust **6/10**. This checkpoint implements two
useful prerequisites; it does not complete the goal or award further points.

## Typed Rust flow

The whole-file reader now tracks bounded immutable values rather than just one
syntax template. It distinguishes literal string references, environment
iterators/vectors, file-read `Result<String>` values and unwrapped strings.
Supported moves and aliases preserve origin; wrong types, use-after-move,
shadowing, mutation, unknown calls and unsupported control/syntax abstain.
The actual final stdout argument determines the source fact. Printing a literal
replacement produces a supported no-link outcome rather than confusing nearby
reads with output. A no-link outcome is not a safe/full Rust verdict.

Generic `rust-file-stdout` findings are medium REVIEW, with fixed source kind and
pathname SHA-256 only. Public diagnostics and credential-shaped filenames get
the same generic fact; filename shape never establishes secret contents or
malicious intent. No target file is opened. Read success, panics, selected builds,
compilation, physical paths and execution remain unverified. Existing environment
findings, source budgets, native/full-graph holds and installation restrictions
remain. [Scope and primary references](../../docs/experimental/rust-go-scans.md)
cover the exact typed subset and additive historical-unknown `analyzed` counter.

## Selected Actions Git bytes

The new pure [Git object verifier](../../docs/experimental/git-object-proof.md)
checks raw commit/tree/blob consistency under a separately supplied full commit
ID. Bounded canonical tree traversal, modes, portable paths, byte-exact source
snapshots and whole-selection membership prevent substitution or prefix success.
Git SHA-1 here is legacy object identity, not a collision-resistance claim.

The [trusted library integration](../../docs/experimental/actions-git-source-verification.md)
checks every collected normal/large source **before** static workers, auditing
or Jev. Mismatch, selected-path omission and BOM discrepancies fail categorical
errors without target details. Raw proofs never enter Jev or public output.
Only fixed identifiers/counters survive public MCP/cohort projection.

Selected-byte consistency is distinct from archive SHA-256, repository origin,
publisher authentication, all-blob acquisition and complete source analysis.
Missing unselected subtrees remain incomplete. Both whole-repository and
publisher flags stay false, even with a complete tree-object inventory.
Inputs are explicit trusted SDK options, not project-discovered configuration
or new CLI/MCP arguments. The end-to-end artifact adapter remains outstanding.

## Validation

Clean candidate `17998ae6d3e9a69218863380abede89e89f0b0b8`, runtime build
`5796aa34f80a07b92d83e0d2a10945e259a70ddb2997c61d4d463856bbce1416`, passed:

- **1,625 tests**, zero failures and five existing skips (1,630 total); lint passed.
- Existing 88-case calibration, 180 correlated synthetic adversarial and 20
  formerly inspected holdout regression gates.
- Actual packed checks: 20 modules, 16 CLI cases, three isolated MCP/Jev fixtures,
  two inert Cargo library cases and one Actions proof-library case.

The packed proof case observed exact original-source preview, unchanged complete
static report/actual authorization, redacted proof/source markers and rejection
of a bad commit before any model request. Existing SDK/MCP holds and operator
live gates remain. Independent review cleared code, integration, tests and scope.
[Packed receipts](packed-smoke.json) and [manifest](manifest.json) retain pins and
log hashes. Source and packed builds match; scanner package archive SHA-256 is
`fd70965c35af2d73ce71c6f81be9d8f07649a448939a984eef95d0620639c5dd`.
This is the scanner package's digest, **not a pin for a remote action artifact**.

The process guard recorded zero denied external attempts, network, target code,
lifecycle execution, installs or live Jev. Fixed trusted archive/permission
utilities were allowed only for inert Cargo library fixtures; this is not an OS
sandbox. No Git executable or Rust compiler was invoked by the new readers.
No real/private/reserved malicious source was acquired, scanned or uploaded.

## Remaining points

Actions still needs the full archive/identity path with correct remote-action
workspace semantics before an integrity reassessment. Both surfaces need much
broader connected behavior coverage, independently adjudicated original benign
and malicious evidence, and published operational maturity. The existing seven
unavailable/original-unverified Cargo candidates remain unrun; prior Actions
observations remain tied to their original frozen detector. They cannot be
replaced or relabelled to make this checkpoint look successful.

The goal stays active. Further work must satisfy the declared criteria rather
than increase a score for passing synthetic regressions. With release maturity
at zero, even all other components at two would total at most **8/10**.
