# Cargo artifact build-source parity and process bounds

The source/build in [summary.json](summary.json) passed **1,558 tests**, with zero
failures and five existing optional/platform skips. Lint and the 88-case static
benchmark passed. The 180 synthetic adversarial and 20 former holdout cases
retain zero misses/false blocks; their REVIEW and BLOCK results remain distinct.
These repeated, correlated fixtures are not independent accuracy evidence.

The [clean extracted-package receipt](packed-smoke.json) verifies seventeen
expanded runtime modules, eleven CLI cases, MCP/Jev boundaries and two positive
Cargo library cases. Source and packed build IDs match. The library cases verify
archive SHA and manifest identity, collect custom native targets, retain REVIEW
and installationApproval=false, and use Jev preview without live requests.
One target has an unusual extension; another must not acquire Python execution
findings from its suffix. No target source or excerpt is returned by the harness.

CLI/MCP children retain their network/subprocess-denying preload. Separate Cargo
library children allow exactly two trusted tar operations and one fixed
permission-normalization operation per hash-bound inert archive. The record
separates four tar and two permission calls from target execution. Fixed argv,
environment, canonical private paths, archive size/hash and operation ordering
are checked; no arbitrary command or network fallback is admitted. The trusted
fixture builders are separate from the extracted scanner runtime. These Node
API checks are not an OS sandbox.

Supported literal custom Cargo artifact targets now join collection from the
fully read, checksum-bound, identity-verified root manifest. They must already
exist in the bounded extracted inventory and satisfy the existing conservative
path, sensitive-file, UTF-8 and link rules. They are prioritized after the
manifest, deduplicated against ordinary text and charged to the unchanged
shared file/byte limits. Invalid, missing, oversized and unsupported targets
remain partial coverage. Descriptor canonical/inode/single-link checks run
before and after reading. Native context retains neutral text checks while
preventing suffix-only Python/Go/JavaScript proofs; compilation, full graph,
runtime behavior and publisher trust remain unverified.

The first package attempt failed and is retained in
[initial-failure.json](initial-failure.json). A subsequent source-harness probe
identified an omitted trusted permission-normalization operation in its original
allowlist. Review also exposed production command-selection and process bounds:
permission normalization now selects `/bin/chmod` directly with a minimal
environment and receives Cargo's remaining deadline/cancellation signal.
Unsupported platforms fail closed rather than resolving a project-provided
tool. A trusted malicious-PATH sentinel never ran in the regression tests.

Cancellation now requests SIGKILL and settles after the direct child closes and
is reaped. Failed local output readers close so inherited pipes cannot extend
that settlement. One independent inert 80-ms timeout probe settled in about
85 ms after the fix; this is a scenario check, not a timing SLA. Success output
still drains completely. Trusted descendant fixtures have explicit cleanup;
**process-tree containment is not claimed**. No audited package code, compiler
or lifecycle script ran during these checks.

The [retained five-control replay](retained-replay.json) reused the same original
archive assertions and external manifest pin with network APIs denied. All five
remained REVIEW, zero errors and zero network attempts; projected results match
the original capture exactly. No new source was acquired. These unlabelled
controls contain zero declared build references, so the new positive artifact
admission behavior is supported by inert regressions, not a real positive
custom-reference cohort. The earlier planned replay superseded by runtime fixes
is retained as not run, separately from this completed replay.

Old reports and the first failed attempt remain intact. No malware recall,
benign false-positive rate, safety guarantee or higher maturity score is inferred.
The separate malicious-Cargo metadata candidates remain unresolved/not run;
advisory-only BLOCK evidence remains distinct from source detection. All work is
local and unpublished, with no new live Jev upload. See
[the supported API and limits](../../docs/experimental/rust-go-scans.md).
