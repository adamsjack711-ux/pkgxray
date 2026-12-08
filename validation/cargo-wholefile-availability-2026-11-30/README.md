# Pinned whole-file candidate availability

One fresh Cargo candidate has a primary advisory pin for an exact original
source file and version. That is a **whole-file SHA-256**, not an original archive
checksum. Selection and the bounded acquisition contract were frozen before the
request, with package identities and evidence receipts kept privately.

The one permitted fixed archive GET returned a non-200 response. No redirect,
retry or fallback followed it. No opaque archive was retained, listed or
extracted; no original file was verified, source inspected, scanner run or model
request made. The case remains **unavailable/not run**, with zero scan errors
observed because no scan occurred. The receipt does not identify the particular
HTTP status beyond non-200; no stronger status claim is made.

This selection is separate from the seven historical Cargo baseline selections
and the [new archive-pin candidate](../cargo-original-pin-availability-2026-11-30/README.md).
Family independence is unresolved; these records cannot be summed into a count
of independent malicious families. No current replacement or reconstruction was
substituted. A later successful opaque capture would still require a separately
frozen evaluation candidate and exact original-file verification before source
analysis; an operator archive hash alone would not authenticate the incident's
original archive.

The adjacent public aggregate preserves the private receipt and execution
contract hashes. Scores and accuracy estimates are unchanged.
