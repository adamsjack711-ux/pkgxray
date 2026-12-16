# Bounded Rust control-flow checkpoint

Frozen source: `ad1351f61db1643c6c893beafd6fdf7429473e3a`.
Runtime/packed build:
`5421cdb0091ed81c4ff56fd36a759a62cccf8e1f404f07fcc24e9cea1fb6abc3`.
Package archive SHA-256:
`828b935d8f2fe5ad99b1de73603c54b8b9486008482b74df24a35d815ec94584`.
All gates ran against this clean committed candidate.

Cargo/Rust now connects captured manifest-bound source roles to typed lexical
bindings, mutable overwrite/clear/append, correlated branch states, local helper
arguments/returns and three source/sink families: stdout, file-write requests and
explicit Command arguments carried to launch requests. Dormant helpers, dead
arms, redaction, moves/type conflicts, reset/unlaunched builders, unknown syntax
and resource failures have contrary cases. New unit facts fail closed; existing
independent and successful legacy facts remain preserved.

The [prospective scope](../../docs/experimental/rust-cfg-design.md) was frozen
before implementation. Independent code review found and resolved quoted-token
dispatch, operand-return handling, receiver overlap, distinct Rust API types,
chained comparisons and structural-depth protection before integration.
The [implementation scope](../../docs/experimental/rust-cfg-flow.md) retains
unknown compilation, build selection, macro invocation, IO success, physical
paths, sensitivity, executable/shell/network semantics and native/full graphs.
Facts remain conditional medium REVIEW. No compiler or target program executes.

The full suite passed **1,690 of 1,695**, zero failures and five existing skips.
Lint and the existing 88 calibration, 180 correlated synthetic adversarial and
20 formerly inspected holdout gates passed. These counts are engineering
regressions, not independent accuracy evidence.

The extracted package passed 25 runtime-module, 23 CLI and three MCP fixture
checks; two Cargo archive SDK cases; one selected-Git proof case; one pinned
Action archive SDK case; three declared-source SDK cases; and four additional
Rust control-flow SDK cases. The seven source-flow SDK checks compare captured
source and Jev excerpts with independently read original fixture bytes, compare
full reports and freshly calculated authorization, and retain false installation
authority. The four new cases include helper/branch stdout, mutable helper to
file-write, argument-to-launch, and both-arm redaction without a relationship.
No target source or live Jev ran. The configured remote CI matrix has not run.

A separate model-agent code-and-rubric assessment supports **Cargo/Rust 7/10**,
components **2, 2, 1, 2, 0**, under the unchanged criterion. The basis for behavior
2 is substantial connected analysis across the entire prospectively declared
meaningful scope, rather than added syntax shapes, pass counts, REVIEW holds or
the target score. The reviewer read code/docs/tests but ran no tests, compiler or
reserved corpus; this is not an external security audit or accuracy measurement.

Actions remains **6/10**, components **2, 1, 1, 2, 0**. Its broader input-flow work
is incomplete and not credited. Empirical scores remain 1: sealed opaque inputs
have pending source verification/labels and were not scanned. Release scores
remain 0: no adapter publication or remote operational evidence occurred. The
10/10 goal remains incomplete, and installation authorization remains false.
