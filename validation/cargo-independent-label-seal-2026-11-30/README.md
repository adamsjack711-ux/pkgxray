# Prepared Cargo inputs and independent label seal

Two previously selected control archives were prepared under separate approved,
hash-bound contracts after freezing detector source
`ad1351f61db1643c6c893beafd6fdf7429473e3a`, runtime
`5421cdb0091ed81c4ff56fd36a759a62cccf8e1f404f07fcc24e9cea1fb6abc3`.
A clean detached checkout preserves that candidate independently of ongoing work.

The preparation tool uses bounded archive validation/extraction, exact
materialized inventory checks, stable single-link reads, raw source hashes and
BOM-preserving UTF-8 roundtrips. It produced 27 selected source files across both
cases, with six omitted files retained as unknown. Source payloads remain private;
neither target code nor a compiler ran. The helper's 14 inert tests and the full
checkout suite passed: 1,704 passed, zero failed, five existing skips. This is
infrastructure verification, not a new detector build or accuracy measurement.

A fresh source-adjudication agent, started with no inherited conversation,
received only the prepared original inputs, primary audit metadata and evaluation
rules. It received no detector implementation, developer findings or scanner
outputs. Two case annotations and their provenance were sealed before evaluation.
This is a model source review, not a human security audit; general prior model
knowledge and disclosed package identities are not controlled. No historical
human-audit/archive byte binding or universal benignity is certified.

The label contents have **not been unsealed by the evaluator**, and no frozen
scanner evaluation has run. Sealed annotations may include unresolved judgments;
two sealed cases do not imply two definitive benign labels. Later evaluation
requires a separate approved contract, retains every selected/error/not-run and
coverage denominator, and cannot tune the frozen candidate on the labels.

The aggregate contains only counts and provenance hashes. Case identities,
original source, labels and eventual per-case results remain private under the
[evaluation protocol](../../docs/experimental/labelled-evaluation-protocol.md).
Scores remain Actions 6 and Cargo/Rust 7. Empirical and release maturity have not
increased; live Jev and installation authorization remain disabled for this phase.
