# Bounded typed Rust control and call flow

This implementation follows the [prospective frozen design](rust-cfg-design.md).
It adds connected configuration/source analysis to the existing immutable Rust
reader. It does not establish a new maturity score, real-world accuracy,
malicious intent, valid compilation or installation authority. Tests use inert
source fixtures; no Rust compiler, target code, host credential reads or live Jev
request is used. The later [common build-script slice](rust-common-build-script-subset.md)
adds explicit std imports, inert attributes and OsString values. Its private
observations of previously exposed source are development evidence only; committed
tests remain handwritten inert inputs and new reserved controls remain unopened.

## Source and role authority

Existing complete original manifest/target capture rules remain the only source
of declared build-script/proc-macro profiles. Hashes bind raw captured bytes to
the analyzed UTF-8 text; BOM, truncation, partial reads, mismatched namespaces,
ambiguous/conflicting declarations and forged public ledgers cannot supply a
profile. A custom suffix is eligible only with that collector-owned profile.
Generic `fn main` facts remain untagged even when an unrelated proc-macro role
exists. The exact supported function-like macro still requires `extern crate
proc_macro`, its one attribute, the explicit TokenStream signature and input
passthrough. Cfg, derive, unknown attributes, other macro forms and external crates are
unmodeled. The common build-script slice permits only its explicit inert
attribute and std-import whitelist. Declaration does not prove selected build or macro invocation.

## Supported language and transfer

`rust-flow-ir.js` lexes a bounded ASCII Rust subset into private scoped binding
IDs and function bodies. `rust-flow-analysis.js` first checks every helper and
syntactic arm for supported types/ownership, including false arms. It then
transfers disjunctive states from the main or declared macro entrypoint. Dormant
helper sinks emit no facts. Unknown syntax/calls, invalid types, moves, missing
initialization, receiver overlap or resource exhaustion discard all new facts
for that source unit. Other files' independent static findings remain intact.

Supported statements are immutable/mutable `let`, initialization/assignment,
blocks, `if`/`else`, explicit return and expressions. Helpers are same-file,
acyclic, monomorphic functions with explicit owned String/OsString, bool or unit parameter
and return types. There are no loops, escaping references, generics, closures,
traits/impls, unsafe, arbitrary type/import aliases or external-library models. Literal string
references and booleans copy; owned String/OsString, file Result, environment iterators,
vectors and Command builders move. Formatting borrows. Runtime/API variants with
different Rust types remain distinct, including Vars versus VarsOs vectors and
Command launch result types. Syntactically chained comparison operators and
quoted tokens pretending to be keywords/punctuation are rejected.

Known sources are exactly resolved standard-library `env::vars`/`vars_os` collected into
an explicit standard Vec and literal-path `fs::read_to_string`, with exact
unwrap/expect success handling. Ordinary std bindings are assumed, not compiled
or authenticated. `env::var_os(literal).is_some()` supplies an unknown guard
without a host lookup. Repeated tests of the same immutable Option/bool retain
correlation. Its successful unwrap/expect yields a distinct OsString source value
and records the Some constraint. Unknown environment contents and availability
are never read. Guard copies, negation, boolean-literal equality, lazy `&&`/`||` and
known literal comparisons preserve separate feasible states. Unsupported
comparisons abstain. There is no taint union after losing branch correlation.
All syntactic arms still validate even when their flow is pruned as dead.

String construction, immutable moves, overwrites, `clear`, literal `push_str`
and supported standard formatting track source origins. Literal replacement or
clear kills its output relationship; this is not secure memory erasure. Unknown
transformations are not treated as redaction. Mutable method arguments cannot
reference/reassign their receiver root; this conservative rule avoids nested
borrow conflicts and stale snapshots without pretending to model Rust's full
borrow checker. References returned by Command builder methods cannot escape
into locals/helper arguments.

Three medium-severity REVIEW-only sink families are supported:

- Standard stdout formatting of source-derived text or debug-formatted complete
  environment vectors or debug-formatted individual OsString environment values.
- `fs::write(literal destination, text)` requests with source-derived String or
  literal-reference text. Destination identity is a pathname hash only.
- Source-derived text passed as an explicit Command `.arg`, then carried into
  `.status`, `.spawn` or `.output`. A literal program operand can have a hash;
  typed dynamic String/OsString programs have no guessed hash. Executable identity
  remains unresolved in both cases, and the launch method is a fixed enum. Unlaunched or reset builders emit no launch
  relationship. No executable lookup, shell interpretation, HTTP/network model,
  actual execution or successful delivery is inferred.

Public and credential-shaped filenames receive the same generic source/sink
classification. Physical paths, source contents/sensitivity, runtime reachability,
compilation, features/cfg, IO success, native behavior and the full graph remain
unverified. Native/graph/build-selection holds and false installation flags stay.
Cargo's captured build-script stdout is not certified terminal delivery.

## Bounds, compatibility and projection

Existing source selection retains 128 KiB/file, 12,000 tokens, 128 files and
4 MiB aggregate. New IR bounds are 8 functions, 128 statements/unit, block depth
8, expression parsing depth 16, 4,096 IR nodes and structural depth 48. The
iterative structural preflight runs before recursive IR visitors, so long
loop-built binary/postfix chains cannot bypass depth protection. Transfer bounds
are 16 paths, graph call depth 4, 32 dynamic call contexts, evaluation depth 32,
4,096 steps/unit, 65,536 steps/pass and 128 total facts/pass. Validation work
counts toward transfer bounds. A failed threshold can record the single
attempted step beyond the ceiling; subsequent units do no new transfer work.
These are data/work limits, not wall-clock preemption, an RSS sandbox or complete
Rust parsing/typechecking.

Successful legacy reader results run first and keep their match object shapes,
source categories, lines and indices. All admitted legacy facts reserve space
before CFG facts, so new analysis cannot crowd them out. The old 32-statement
reader is retained; previously unsupported valid forms (mutation, lexical
shadowing, helper bodies, explicit unit return, longer supported units and Vars)
are tested explicitly under the new scope. The bounded legacy reader is separate
from new transfer-step accounting. Total fact and collection bounds cover both.

`rustSourceSignals.scope` now identifies `rust-typed-cfg-stdlib-flow-subset`.
Historical literal and immutable scopes remain preserved when projecting saved
coverage. Additive `controlFlow.statusCounts` (matched/analyzed/abstained/budget),
`transferSteps` and fixed limits describe only attempts that reached the new
engine; absent historical values remain null. Top-level counts retain their
existing meanings. Fixed counters are reused in MCP and cohort projections,
with no IR, local/function names, literal paths/programs, or derived source text.
New findings expose source/sink enums and SHA-256 values only, alongside existing
ordinary source citations. Native behavior and graph flags remain false.

Jev uses only the already captured original source excerpt. No IR, generated
Rust, decoded/transformed text or additional source enters the model request.
An inert integration test compares full static reports and actual authorization
outputs with/without no-key preview; no request is made.

Primary semantic references:
[Rust if expressions](https://doc.rust-lang.org/reference/expressions/if-expr.html),
[operators and assignment](https://doc.rust-lang.org/reference/expressions/operator-expr.html),
[ownership](https://doc.rust-lang.org/book/ch04-01-what-is-ownership.html),
[Command](https://doc.rust-lang.org/std/process/struct.Command.html),
[file writes](https://doc.rust-lang.org/std/fs/fn.write.html), and
[the original Cargo role boundary](cargo-declared-source-flow.md).


## Exact integer source subset

The typed CFG reader accepts explicitly suffixed `i32`, `u32`, `i64`, `u64`,
`i128` and `u128` literals, including decimal, `0x`, `0o`, and `0b` spellings
with Rust underscore separators. It bounds each literal token to 256 characters
before exact `BigInt` parsing and rejects values outside the declared type.
Signed unary minus is supported only directly on a literal, including each
signed minimum. Unsigned negation and grouped or variable negation abstain.
Canonical decimal strings carry values through the private IR and transfer
state; no `BigInt` value appears in reports or JSON.

Integer bindings are Copy values. Supported declarations, assignments and
same-file helper parameters/results preserve the exact type and value. Same-type
`==`, `!=`, `<`, `<=`, `>` and `>=` comparisons prune feasible paths exactly;
existing boolean guards preserve branch correlations. Primitive integer `{}` and
`{:?}` formatting introduces no source origin. Environment-controlled selection
between integer constants does not become environment payload dataflow. All
syntactic arms and dormant helper bodies still undergo type and ownership
validation before facts are emitted.

Unsuffixed literals abstain, even with a type annotation: this subset does not
implement Rust's whole-program integer inference or defaulting. Other integer
types, pointer-sized integers, arithmetic, casts, bitwise operations, integer
references, unknown calls/methods, async syntax and lifetimes remain unsupported.
Overflowing literals abstain even under a source lint attribute; the reader never
assumes wrapping or compiler settings. Acceptance establishes a conditional
source relationship, not compilation, execution, IO success, build selection or
installation permission.

These restrictions follow the Rust Reference's
[integer literal](https://doc.rust-lang.org/reference/expressions/literal-expr.html#integer-literal-expressions)
and [operator overflow](https://doc.rust-lang.org/reference/expressions/operator-expr.html#overflow)
rules while deliberately covering a smaller subset. Original source alone feeds
Jev excerpts; canonical analysis values are never substituted into source input.
