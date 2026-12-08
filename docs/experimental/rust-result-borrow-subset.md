# Bounded environment Results and immediate shared references

The Rust source analyzer recognizes exact `std::env::var` calls with validated literal keys. The abstract result carries a fresh success predicate for each call and a UTF-8 `String` payload on success. `unwrap()` and `expect("literal")` consume it; an error terminates that abstract path before later output requests. `is_ok()` and `is_err()` inspect the same result without moving it. Their booleans are control facts and do not become environment payloads. Independent reads, including reads of the same key, do not share a success predicate. This source analysis never reads the host environment or runs Rust.

Immediate shared borrows of live local `String` and `OsString` values are supported at these boundaries:

- `Command::new(&value)` and `.arg(&value)` copy a program or argument into the command. Program selection remains distinct from argument payloads. Dynamic programs remain executable-identity unresolved.
- `std::fs::write("literal-destination", &content)` models content provenance separately from its destination.
- The existing single-value `println!` and `format!` subset can read the shared value. `OsString` still requires debug formatting.
- A same-file bounded helper may accept `&str`, `&String` or `&OsString`, read or forward that parameter, and return an owned supported value. The only added coercions are a string literal or borrowed `String` into a known `&str` parameter.

Argument evaluation is ordered. A shared loan remains active through the remaining arguments and the call, so a later argument cannot move, assign or mutate its owner. Existing overlapping mutable-receiver checks remain. Loans end when the call returns: later statements may move or clear the original. Clearing an original after `.arg(&original)` does not erase the provenance of the command's already-copied argument.

Stored reference aliases, reference assignments, reference-valued block escapes, reference-returning helpers, borrowed temporaries, mutable/nested/raw references, explicit lifetimes and custom coercions remain unsupported. Reference parameters cannot be converted into owned values by an unmodeled operation. Imports named `str` are refused so an owned imported type cannot masquerade as the primitive reference target. These are conservative subset restrictions, not a general Rust borrow checker.

The subset does not add Result combinators, closure defaults, `?`, `match`, generic Result/error types or error-payload extraction. Dynamic file destinations, child-output contents, path joins, rich string/version parsing, loops, modules and behavior-changing attributes retain their existing abstentions. Missing and non-Unicode environment errors are not fabricated as successful string payloads. Unknown syntax or ownership/type combinations invalidate the whole unit without retaining partial facts.

All existing file, token, IR, function, path, call, step and fact limits remain unchanged. Immediate loans add ceilings of 32 active argument frames and 128 distinct borrowed owners per frame. Findings keep the existing request-only schemas, source coordinates, hashed origins and declared-source proof. Behavioral coverage remains partial; native and dependency-graph behavior remain unmodeled, and source facts confer no installation authority.

The regression programs are newly authored inert examples. Original sources, reference labels and detector results were not used as implementation fixtures or replayed. No detection-accuracy, corpus-family, score or release-readiness increase follows from these engineering checks.
