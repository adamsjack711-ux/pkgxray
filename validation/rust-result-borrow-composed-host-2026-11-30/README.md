# Bounded Rust Result and shared-reference support

The Rust reader now models exact literal-key `std::env::var` Results and immediate shared references into known standard calls or nonescaping readonly helpers. Result success predicates remain control-only; failed unwrap paths terminate execution after full-body validation. Loan frames prevent later arguments or callees from moving, assigning or mutating a borrowed owner. Stored/escaping references, mutable references, lifetimes, generic combinators and richer native behavior remain unsupported.

The new inert integration checks preserve original source, the complete static report and coverage, actual authorization, and original-only advisory Jev preview references. Native behavior and the dependency graph remain unmodeled. Both mandatory holds remain, and no installation is authorized. Program selection, explicit arguments, write destinations, written contents and conditional constant output are kept separate.

The implementation's focused checks passed 116 tests and lint. Its full suite recorded 2,025 passes, one failure and five skips: the unchanged inherited-pipe test failed an assertion without logging the actual completion reason. That failure is preserved, and its cause has not been established.

A separate reviewed fixture change now waits for an identified live descendant before requesting an abort, rejects completion already present before that abort, and requires an atomic completion message with matching identities and the actual pipe error. Missing, unknown and bounded-fallback outcomes fail. Its focused run passed seven tests and recorded EPIPE. This checks direct-child teardown and reader closure, not process-tree containment, and does not reinterpret the earlier failure.

The composed revision then passed the actual full host suite: **2,033 passed, zero failed, five skipped**; lint passed. All 1,515 tracked files matched Git before and after. These are trusted scanner and inert fixture checks, with no original replay, compiler, target or live model execution. Independent product review also cleared the declared subset using six additional inert text probes.

The new runtime has not yet completed retained-package or Linux-matrix validation. Prior runtime evidence is not silently transferred. No accuracy, empirical adequacy, publication or score increase is claimed; Actions and Cargo remain 7/10 each.
