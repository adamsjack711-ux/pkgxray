# Prospective bounded Rust control-flow and call analysis

This design is frozen before implementation or evaluation, against source
`027b4fc5e`. Its purpose is substantial connected Cargo configuration/source
analysis, not another exact source envelope. It does not by itself establish
behavior coverage 2, detection accuracy, malware intent, publication maturity
or installation authority. Independent review of the completed supported scope
must precede any new engineering assessment. No real/private/reserved corpus,
compiler output or live model responses informed this design.

## Supported scope

Existing private collector-owned Cargo source-role authority remains unchanged:
complete original manifest/target hashes bind a build main or the exact supported
function-like proc-macro entrypoint. Generic main source facts remain untagged.
The reader recognizes a small typed Rust language with scoped immutable/mutable
locals, assignments, blocks, if/else, returns and monomorphic same-file helpers.
It does not execute Rust. It parses source into a private IR, validates types and
ownership, then computes bounded abstract source/sink relationships.

All syntactic arms and all local helper bodies must satisfy the supported
syntax/type/ownership rules, including dead arms. Uncalled helpers produce no
entrypoint flow facts. Runtime reachability, build/feature/cfg selection, valid
compilation, macro invocation, IO success and physical file identity remain
unverified. Unsupported native behavior and the full dependency graph remain
mandatory holds.

Value domains include literal string references, owned String, booleans,
environment iterators/vectors, file results, local-helper arguments/results and
Command builders. Known standard-library operations supply three sink families:

1. Standard stdout formatting of supported source-derived values.
2. `std::fs::write` request with a literal destination and source-derived text.
3. An explicit Command argument carried into a known launch request
   (`status`, `spawn` or `output`). No argument-to-executable/shell/HTTP/network
   interpretation, actual execution or successful transfer is certified.

Environment/file sources retain the existing typed semantics. Environment
presence tests can supply unknown boolean guards without reading the scanner's
host environment. Literal paths/programs are represented publicly by hashes,
not their values. Sensitive-looking and public filenames receive the same
generic source/sink classification. All resulting facts remain medium REVIEW.

Only absolute standard-library calls and known monomorphic local functions are
modeled. Local function signatures use explicitly supported owned String, bool
or unit types; recursive calls, generics, traits/impls, unsafe, closures and
escaping references are outside scope. Proc-macro input passthrough retains its
existing restriction. External crates remain unresolved: no library is treated
as an HTTP, crypto or serializer API merely from its name. Ordinary std bindings
are an explicit assumption, not toolchain or publisher authentication.

## Mutation, control and invalidation

Binding IDs are lexical, not just names. State tracks type, initialization,
mutability and moves. Formatting borrows; consuming operations move owned values;
literal string references and booleans are copied. Illegal assignment, missing
initialization or use after move invalidates the affected unit's new facts.
Known String overwrite/new literal/clear kills its output-origin relationship;
clear is not a claim of secure memory erasure. Appending a known literal retains
existing source origin. Unknown transforms are unmodeled, never called redaction.

Branches retain bounded disjunctive states and guards. Contradictory conditions
on the same immutable boolean value can be pruned; known false arms emit no
facts, but still undergo static validation. Assignment creates a new value and
must not retain stale guard/source relationships. Path correlation must never
be discarded into an unqualified union and then presented as a witnessed flow.
If correlation/state budget is lost, discard this pass's facts for that unit and
retain an explicit gap. Unknown calls, methods, operators, attributes/cfg or
unsupported syntax invalidate the affected whole unit rather than clear taint
and produce a safe result. Existing independent static findings are not cleared.

A Command receiving data but never reaching an explicit launch request produces
no argument-to-launch fact. Resetting a builder kills its previous argument
state. Data passed by value obeys its Rust move semantics. No executable lookup,
PATH interpretation, remote request or target IO is performed by analysis.

## Private APIs and bounds

Proposed module boundaries:

- `rust-flow-ir.js`: bounded lexer/parser and private scoped IR construction.
- `rust-flow-analysis.js`: type/ownership validation, abstract control/call
  transfer and known standard-library models.
- `rust-source-signals.js`: existing API/orchestration compatibility, verified
  role profiles, aggregate limits and source-free public coverage.

Preserve the current 128-KiB source-file, 12,000-token, 128-file/4-MiB aggregate
and original-source/BOM/truncation boundaries. Additional hard ceilings are
8 functions, 128 statements per unit, block depth 8, 16 live paths, call depth 4,
32 call contexts, 4,096 transfer steps per unit, 65,536 steps across the pass and
128 facts across the pass. No unbounded call/branch expansion or compiler process
is permitted. Budget failures retain explicit coverage gaps and discard affected
unit facts. These are data/work bounds, not synchronous OS preemption or an RSS
sandbox. Caller-supplied coverage fields never grant a role profile.

## Required negative and integration evidence

Before completion, demonstrate at least:

- Constant replacement/clear before a sink, both-arm redaction, overwrite after
  source capture and append-literal preservation.
- Correlated contradictory guards, known-dead arms, branch-only moves, missing
  initialization, invalid type-changing assignment and lexical shadowing.
- Dormant helper sinks, multi-step local argument/return flow, invalid signatures,
  recursion, unknown calls in syntactic arms, aliases/cfg/foreign traits and
  discarded or reset Command builders.
- All three sink families, constant non-source outputs, and equal treatment of
  public and credential-shaped source/destination names.
- Existing manifest/source-role, artifact/local namespace, full-byte/BOM and
  custom-suffix boundaries; forged coverage does not supply authority.
- Bounds for nested syntax, disjunctive paths, calls, transfer work, facts and
  aggregate work, with no correlation-union or prefix proof on exhaustion.
- Existing reader output/category/scope compatibility, including historical
  projected unknowns. No silent loss or reclassification of earlier supported
  generic facts.
- Original-source-only Jev preview, unchanged full static reports and actual
  authorization policy, safe CLI/MCP/cohort projection and packed parity.

Fixtures must be inert source data. No Rust compiler, target program, source
acquisition or live Jev request may run for this implementation. Private IR,
variable names, literal paths/programs and newly derived source text must not
enter public metadata or additional Jev excerpts. Parent-owned package/CI and
validation integration will be reviewed separately after the implementation.

Primary semantic references: [Rust if expressions](https://doc.rust-lang.org/reference/expressions/if-expr.html),
[assignment and operators](https://doc.rust-lang.org/reference/expressions/operator-expr.html#assignment-expressions),
[ownership](https://doc.rust-lang.org/book/ch04-01-what-is-ownership.html),
[Command arguments and launch methods](https://doc.rust-lang.org/std/process/struct.Command.html),
[file writes](https://doc.rust-lang.org/std/fs/fn.write.html),
and [the existing Cargo source-role scope](cargo-declared-source-flow.md).
