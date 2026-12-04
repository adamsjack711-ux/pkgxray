# Bounded local Rust stdout macro template

The Rust source reader recognizes one crate-root `macro_rules!` declaration,
placed before every function, with the exact template below. This is source-data
analysis: pkgxray does not execute or compile Rust, invoke a macro expander, or
construct a carrier source module.

```rust
macro_rules! emit { ($value:expr) => { println!("{}", $value) } }
fn main() {
    let token = ::std::env::var("INERT_KEY").unwrap();
    emit!(token);
}
```

The name and metavariable may differ. The output builtin may be bare `println!`
or absolute `::std::println!`; the literal format may be exactly `"{}"` or
`"{:?}"`. A semicolon after the body invocation or the single rule is accepted.
The invocation must use parentheses with exactly one supported expression and no
trailing comma. The declaration uses braces and the matcher uses parentheses.
These delimiter restrictions deliberately exclude otherwise valid Rust.

A recognized invocation creates an existing typed formatting IR node at the
**original invocation** position. Its argument is the directly parsed original
expression, with original positions intact. Existing transfer checks evaluate
that expression once under formatting's borrowing rules. Owned moves within an
argument still move; repeated output borrows of a live String remain possible.
Only the existing supported source origins flow to the existing stdout fact.
Constants and cleared/replaced values do not gain origins. No new sanitization,
declassification, integer approximation, or type coercion is introduced.

The whole source unit refuses unsupported syntax, with no partial facts. The
fixed `unsupported-declarative-macro` diagnostic means the declaration or
invocation needs manual review outside this template. Function-local/module
macros, later/duplicate declarations, extra arms, repetitions, extra/mismatched
metavariables, different fragment kinds, local-name capture, helper macro calls,
format capture/width/extra arguments, attributes affecting resolution, and nested
declarative invocations are outside scope. Existing parser refusals may identify
an earlier unsupported token, module, attribute, expression, or call instead.

Bare `println!` is admitted only in a whole unit whose accepted syntax cannot
introduce a competing macro: declarations named `println`, imports named
`println`, additional macro declarations, modules, extern imports, and unknown
macro syntax refuse. The supported template has no definition-site local
bindings. This intentionally avoids simulating general Rust mixed-site hygiene.
Qualified local invocation/export/import resolution is unsupported.

There is one declaration and at most 32 invocations per unit. The existing
12,000-token, statement, expression, IR, call, path, fact and transfer budgets
remain in force; exceeding the invocation limit reports
`declarative-invocation-budget`. Source byte/file budgets still apply. Only
expression forms already supported across the existing subset are admitted;
underscore and const-block expressions refuse rather than assuming a Rust
edition. These limits bound recognition and transfer, with no expansion engine.

Scanning remains advisory REVIEW with installation held. Jev preview receives
only collected original source excerpts and cannot alter the deterministic
report or installation authorization. This is authored generic subset coverage,
not evidence of detection accuracy or a private-case fix.

The design follows the official [Rust Reference: macros by example](https://doc.rust-lang.org/reference/macros-by-example.html),
particularly the sections on fragment forwarding, metavariables, textual scope,
shadowing, and hygiene. General Rust allows substantially more syntax and
resolution behavior than this reader accepts.
