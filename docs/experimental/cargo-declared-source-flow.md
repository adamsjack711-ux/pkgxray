# Declared Cargo source roles and typed Rust flow

This experimental layer connects three bounded observations: a supported Cargo
manifest declaration, the exact original source bytes captured for its target,
and a supported typed Rust entrypoint/source-to-stdout linkage. It adds no target
execution, Cargo invocation, compiler, remote acquisition or live Jev request.
These are **medium-severity REVIEW source facts**, not malware labels or evidence
that the target was selected, compiled, invoked or delivered any output.

## Declaration and original-source binding

A complete root `Cargo.toml` supplies either an ordinary package build declaration
or a supported procedural-macro library target. Build handling retains the
existing default `build.rs`, explicit literal path and disabled-build semantics.
For procedural macros the supported form is one plain `[lib]` table with
`proc-macro = true` and an optional plain, single-line literal `path`; its default
is `src/lib.rs`. False/absent macro flags do not supply this role. Quoted/dotted/
inherited aliases, inline/root-dotted library definitions, duplicate declarations,
ambiguous tables, crate-type overrides and unsupported field forms remain
unresolved. Library names `std`/`proc_macro` are conservatively unmodeled. Existing
manifest identity and package-build APIs retain their prior parsing behavior.

Targets use existing manifest-relative safe-path, sensitive/generated-path,
no-link, regular/stable read and shared file/byte/reference limits. Declared build
and macro sources share those budgets and are queued without duplicate reads.
No workspace or dependency-graph resolution is added. Incidental Cargo metadata
in a selected Go scope cannot admit a new target or supply a Rust role.

A role requires a fully captured manifest and target: UTF-8 re-encoding must
match the raw hashes/byte counts retained by the guarded readers. Truncated,
omitted, binary, linked, case-aliased, missing or policy-refused targets cannot
supply a profile. BOM removal that changes the original bytes causes a mismatch;
bytes are never repaired to make a role bind. Conflicting build/macro roles for
one target are unmodeled. Private collector-owned plans and profile snapshots
are held separately from public coverage. Fabricated/copied coverage ledgers do
not reconstruct authority, and repeated finalization rechecks original plans
against the actual complete reads. Artifact roles are scoped to each verified
crate's root manifest and remapped with its actual collision-free namespace.

Context-only lexical hashes can keep already captured declared native targets
from acquiring Go/Python/JavaScript behavior merely from a misleading suffix.
They never admit/read a refused path or supply a positive entrypoint profile.
Unsupported manifest forms with no recoverable target context remain a gap; no
claim of universal native language resolution is made.

## Typed entrypoints

A bound build source can use the existing exact `fn main()` typed-flow profile.
The finding records `declaredSourceRole: cargo-build-main` with manifest/source
SHA-256 values. Cargo captures build-script stdout; a linkage to stdout does not
certify terminal delivery or exfiltration.

A bound procedural-macro source can use this deliberately small whole-file
wrapper:

```rust
extern crate proc_macro;
#[proc_macro]
pub fn expand(input: ::proc_macro::TokenStream) -> ::proc_macro::TokenStream {
    let result = ::std::fs::read_to_string("inert-public-config.txt");
    let contents = result.expect("inert example");
    ::std::println!("{}", contents);
    input
}
```

The exact `extern crate` avoids relying on edition-specific extern-prelude
resolution. Only one function-like macro attribute and signature are supported;
the unchanged input parameter must be the final return expression. It cannot be
shadowed, moved, printed, transformed or replaced. Other attributes, derives,
attribute macros, imports/aliases, helpers, modules, calls, conditions and cfg
selection are outside the subset. A dormant `fn main()` in a macro library may
retain its earlier generic conditional source fact but is **not** labeled a
procedural-macro trigger.

The body retains the bounded typed immutable model: literal string references
are copied; environment iterators/vectors and file Result/String values move;
formatting borrows; unknown types/methods or use-after-move abstain for the entire
file. Up to 32 statements, one terminal stdout call and the known passthrough
return are supported. Literal replacement of the output yields a supported
no-link result, not a general redaction certification. Generic file diagnostics
can legitimately match, irrespective of whether the literal filename looks
sensitive. No credential contents or malicious intent are inferred.

Only a complete, hash-bound role permits Rust parsing of a custom native suffix.
This is declaration authority, not suffix guessing. All existing source-fact
file/token/comment/expression/aggregate bounds and path exclusions remain.
Unknown entrypoints, omitted facts and budget limits remain explicit. Macro
invocation by a consumer, Cargo build/feature selection, valid compilation,
physical file reads, successful output, native behavior and the complete graph
are unverified. Installation remains unauthorized; no score increase follows
from this implementation or its synthetic tests alone.

## Coverage and Jev

`cargoSourceRoles` separates target capture status from flow status (`linked`,
`no-link`, `unmodeled-entrypoint`, `abstained`, `budget`, `excluded` or
`not-inspected`). A captured source is not a fully modeled body. Public local,
artifact and cohort projections contain only fixed scope/role/status counters,
with native/graph/build-selection flags fixed false. Source target names and
private profile data are omitted; ordinary existing source-file citations remain.
New finding fields contain only a fixed role and source/manifest digests.

Optional Jev preview still selects original captured source only. Inert local
and verified-crate fixtures test unchanged static findings and actual
installation-authorization policy. No corpus, private/reserved source, real
compiler output or live model response informed this subset.

Primary references: [Cargo build scripts](https://doc.rust-lang.org/cargo/reference/build-scripts.html),
[Cargo library targets](https://doc.rust-lang.org/cargo/reference/cargo-targets.html#library),
[function-like procedural macros](https://doc.rust-lang.org/reference/procedural-macros.html#function-like-procedural-macros),
[extern preludes](https://doc.rust-lang.org/reference/names/preludes.html#extern-prelude)
and [the typed Rust model](rust-go-scans.md#bounded-typed-rust-source-to-stdout-linkage).

```sh
node --test test/cargo-source-roles.test.js test/cargo-source-references.test.js test/rust-typed-flow.test.js
```

The later [bounded control/call reader](rust-cfg-flow.md) extends typed bodies
with guarded mutation, same-file helpers and three request/output sink families.
It reuses the same private original-capture role authority and preserves the
legacy reader's successful fact shapes. It does not change declaration,
compilation, selected-build or invocation guarantees.
