# Source integrity and bounded Go follow-up

On the committed revision recorded in [summary.json](summary.json), the full
suite passed **1,509 tests**, with zero failures and five existing optional or
platform skips. Lint and the 88-case static benchmark passed. The 180 synthetic
adversarial cases and 20 former holdout cases retained zero misses and false
blocks. Their REVIEW results remain distinct from BLOCK; these correlated,
previously observed fixtures are not independent real-world accuracy evidence.

[The extracted-package receipt](packed-smoke.json) verifies sixteen runtime
modules, ten CLI cases and MCP redaction/Jev boundaries. The source and packed
build IDs match. The added inert Go case produces its expected static BLOCK
without compiler, target execution or external requests. Jev preview remains
advisory and live review remains operator gated. No new live Jev run was needed;
[the prior synthetic live evidence](../jev-expanded-2026-11-29/README.md) remains
separate and unchanged.

The new Go source reader supports only a bounded standard-library source chain.
Its counters reach MCP and cohort reports through fixed-key projections. Review
found and corrected an invalid constant initializer before integration. Additional
integration tests prevent truncated local prefixes from earning whole-file Go
proof, including lowered per-file/aggregate bounds and the 256-KiB boundary.
Complete same-size neighbors retain their findings. The
[same three pinned public controls](../go-source-signals-2026-11-29/README.md)
remain unlabelled controls: all REVIEW, zero new findings, no accuracy claim.

The host now binds collectors to its selected canonical paths. An independent
inert review found an intermediate-directory retarget in VSIX descriptor reads;
the reader now checks canonical paths and opened file identity before reading
and after the bounded read. Tests cover separate baseline/target parents,
initial normalization, pre-open and post-read swaps, and legacy local aliases.
These checks are not an atomic filesystem snapshot or OS sandbox.

Review also found that file-only MCP approval could widen into Rust/Go sibling
source collection. Manifest scans now require an approved containing directory.
The three manifest forms are rejected before directory collection or Jev when
only the individual file is approved; directory-approved manifest scans continue
to work. Workflow names with control characters are explicitly omitted.

All reproduction trees are inert temporary fixtures. No historical payload,
compiler, target program or installer ran, and no source was uploaded to Jev in
this checkpoint. Existing historical malware REVIEW results and acquisition
failures remain visible in their original reports. Provisional maturity scores
remain engineering judgments, unchanged by this synthetic checkpoint. Changes
remain local and unpublished.
