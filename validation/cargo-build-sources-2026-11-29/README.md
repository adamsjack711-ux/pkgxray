# Scoped Cargo build-source validation

The revision in [summary.json](summary.json) passed **1,527 tests**, with zero
failures and five existing optional/platform skips. Lint, the 88-case benchmark,
180 synthetic adversarial cases and 20 former holdout cases passed. The latter
correlated fixtures retain distinct REVIEW/BLOCK counts and are not independent
real-world accuracy evidence.

[The clean extracted-package receipt](packed-smoke.json) verifies seventeen
runtime modules, eleven CLI cases and MCP/Jev boundaries. Source and packed
build IDs match. The new inert Cargo case collects a custom native source with
an unusual extension while retaining REVIEW and no installation approval. It
never invokes Cargo, Rust, Python, Go or target code.

The local collector follows one supported literal build-source reference from a
fully read root Cargo manifest under existing file/byte limits. Scoped TOML
fields drive both collection and review findings, so descriptions and nested
metadata cannot manufacture build hooks. Missing, partial, linked, unsupported,
sensitive and exhausted references remain explicit gaps. Credential paths and
hardlinks are excluded before source bytes are read. Unsupported local path
names cannot alias a different inventoried path.

Native source context prevents suffix-only Python/JavaScript/Go interpretation,
while preserving language-neutral prompt-injection/Unicode checks and exact
captured filenames/bytes. This is a trusted Set-only library-call option; raw
JSON, coverage fields, arrays and remote arguments cannot select it. Context
matching for refused or case-ambiguous references only abstains from language
inference; it never authorizes reads or claims reference resolution.

Incidental Cargo metadata in explicit Go/root-go.mod scans does not admit extra
native files or suppress supported Go facts. Local context is confined to
already captured local paths; separately collected Cargo artifact context is
confined to its own namespace. The virtual Go fixture verifies that separation
invariant, rather than claiming a reproduced prior exploit. Public MCP/cohort
projections expose fixed counters, including nested artifact coverage, without
raw source-valued reference strings.

Cargo artifact admission retains its earlier text subset. A declared custom
source outside that subset now produces an explicit incomplete reference hold;
this change does not claim full artifact/reference parity, workspace resolution,
compilation, runtime behavior or publisher trust. See
[the supported scope](../../docs/experimental/rust-go-scans.md).

The previous five public Cargo controls were not rerun: their runner removed
staging inputs, so only old pins/results remain. No replacement acquisition or
new five-case observation is claimed. Their original reports remain intact.
[Malicious-case metadata feasibility](../cargo-malicious-feasibility-2026-11-29/README.md)
is likewise separate: three unresolved metadata candidates, no source acquired
or scanned. These checks cannot establish recall, false-positive rate or safety,
and provisional maturity scores remain unchanged.

Independent review plus integration regressions exercised parser authority,
source budgets, native language context, projections and cross-surface scope.
No historical payload was executed or uploaded. Existing Jev live synthetic
receipts remain unchanged; no new live run or release occurred.
