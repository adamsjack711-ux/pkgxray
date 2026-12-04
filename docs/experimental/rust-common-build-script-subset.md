# Common Rust build-script syntax in the bounded flow subset

The existing typed whole-file reader now accepts explicit standard-library `use`
paths, grouped imports, `self` imports and aliases for a fixed set of modeled
modules, functions, macros and types. Imports must precede function items.
Unsupported crates/items, glob imports, associated-item imports, conflicting
bindings, local imports and shadowed imports abstain. Import aliases named `bool`
are conservatively rejected so the modeled primitive Copy type cannot mask an
imported owned type during helper validation. The special `std` and `proc_macro`
root names cannot be rebound by imports either. This is deliberately narrower
than Rust name resolution; unresolved bindings never become assumed std bindings.

Documentation comments are parsed as inner/outer documentation attributes, not
as arbitrary whitespace. At unit-item prefixes, they and literal `doc`/`doc(hidden)`
metadata do not produce code or facts. Dangling or unsupported-position docs and
bare carriage returns in documentation abstain. Exact `allow`, `warn`, `deny` and `forbid` lint-path lists are
accepted before unit items. Their removal from the parser token stream never
changes the collected source or its original Jev excerpts, hashes or coordinates.
`cfg`, `cfg_attr`, `derive`, unknown attributes, macro expansion and crate flags
such as `no_std` remain unsupported. The existing exact verified procedural-macro
signature/role handling remains separate.

`std::env::var_os` has a distinct `Option<OsString>` model. A literal environment
name is represented only by SHA-256; no host environment is read. `is_some` and
`is_none` borrow that option and share its predicate. Successful `unwrap`/`expect`
consumes it, implies the Some branch and yields owned `OsString` origin metadata.
A known-None branch cannot continue through an unwrap to earn a launch fact.
This is a conditional source relationship, not proof that the key exists or
contains sensitive data. `OsString` stays distinct from `String` and file `Result`
values: debug formatting is supported, Display and unknown conversion/clone
methods abstain. Owned moves, helper types and unsupported bodies retain the
existing whole-unit validation rules.

An exactly recognized `std::process::Command::new` accepts modeled `String` and
`OsString` program operands as well as literal `&str`. Program origins remain
separate from explicit `.arg` origins; a source used only as the program does not
earn an argument-source fact. Unknown/custom `AsRef` types remain unsupported.
`programIdentityResolved` is always false: neither literal strings nor dynamic
operands resolve an executable on the target. A `programSha256`, when present,
hashes only the literal program operand; dynamic owned-string programs carry no
guessed program hash. The launch kind remains explicit even without that hash.
No process is started by this model. Environment values passed as arguments are
reported as individual values, never as a whole-environment snapshot.

All original byte, token, function, statement, path, call, transfer and fact caps
are unchanged. In particular, there are still at most eight functions in the
whole-file subset. References, if-let, iterators, loops, arbitrary implementations,
external libraries, native behavior, feature selection and dependency-graph
resolution are not added here. Complex real build scripts can remain abstained;
a plausible prefix or one matching statement cannot clear the unmodeled rest.
Mandatory partial-coverage and false installation holds remain. Jev is advisory;
inert tests compare complete static reports, coverage, original excerpts and
actual authorization policy with and without a keyless preview.

The implementation follows the official Rust descriptions of
[use declarations](https://doc.rust-lang.org/reference/items/use-declarations.html),
[attributes](https://doc.rust-lang.org/reference/attributes.html),
[comments](https://doc.rust-lang.org/reference/comments.html),
[var_os](https://doc.rust-lang.org/std/env/fn.var_os.html),
[Option](https://doc.rust-lang.org/std/option/enum.Option.html),
[OsString](https://doc.rust-lang.org/std/ffi/struct.OsString.html) and
[Command](https://doc.rust-lang.org/std/process/struct.Command.html).
The model does not claim Rust compilation or complete language semantics.

All committed tests are handwritten inert engineering inputs. Development
observations on previously exposed originals remain private development evidence,
not new independent cases, held-out controls or accuracy estimates. A changed
runtime requires a new frozen artifact and platform checks before reserved
original controls are used.
