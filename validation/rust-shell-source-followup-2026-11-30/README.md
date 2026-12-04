# Rust and Shell source-analysis follow-up

Two bounded source checks are implemented, independently reviewed and tested.
Both produce medium-severity REVIEW findings and retain installation holds.

The Rust reader links the exact absolute standard-library whole-environment
iterator through `Vec` collection into exact debug `println!` output. A single
immutable binding is supported. The complete file must match the tiny supported
`fn main()` grammar; unsupported syntax, control flow, additional functions,
attributes, imports, aliases, mutation, other formats and truncated prefixes
abstain. This is conditional source linkage, not proof of compilation, selected
build target, runtime reachability, secret presence, malicious intent or output
delivery. A diagnostic utility can intentionally print its environment. See the
[implemented scope](../../docs/experimental/rust-go-scans.md).

The Shell reader identifies one canonical literal base64 pipeline ending in a
supported interpreter, in explicitly collected composite shell sources. It
decodes bounded UTF-8 data only and retains a hash/byte count/interpreter. Decoded
program text is never executed, returned, recursively scanned, inventoried as
source or forwarded to Jev. Whole-file syntax and complete reference admission
prevent prefix/role ambiguity. Encoding alone is not malicious evidence; normal
encoded installers can match. File staging, conditional execution and decoded
language behavior remain unsupported. This does **not** close the previously
recorded conditional Shell/Python behavior gap. See the
[exact envelope and limits](../../docs/experimental/shell-stage-signals.md).

Jev preview tests use synthetic original source and no transport or operator key.
They preserve static findings, verdicts and real authorization-policy outputs.
No live Jev run was repeated, and no real-source corpus was uploaded. The earlier
[synthetic live result](../jev-review-boundaries-2026-11-30/README.md) remains a
separate observation of its own corpus and source revision. Public MCP and cohort
coverage use fixed numeric projections, with no decoded or source-valued fields.

## Validation

The clean source `ad5fdd4ecae6402a71f15ba850dd3928f06fa3ca`, runtime build
`683fb41163a50fe5010e1e16310a8e303b16279831c63b1f7493e1f7ea307d4b`, passed:

- 1,594 tests: **1,589 passed, zero failures and five existing skips**; lint passed.
- All gates in the existing 88-case calibration benchmark, 180 correlated
  synthetic adversarial cases and 20 formerly inspected holdout cases.
- The actual offline packed artifact: 19 runtime modules, 13 CLI cases,
  MCP redaction/Jev preview/operator gate checks and two inert Cargo library cases.

Both new packaged CLI cases returned REVIEW. Packed and checkout build IDs
matched; archive SHA-256 is
`2a78c689e8bdbd4fca4619f5f4e8aa974a09920f6e280fc43e0b04151c1a77eb`.
[Packed receipts](packed-smoke.json) and [manifest](manifest.json) retain the
results and evidence hashes. The guard recorded zero denied external attempts,
external network, lifecycle execution, installations or live Jev calls. Fixed
trusted archive/permission utilities were allowed for inert Cargo fixtures; this
is a process guard, not an OS sandbox. No Rust compiler, target program or decoded
stage ran. These checks establish regression/package behavior, not accuracy or
independent benignity labels.

## Engineering assessment

The [scorecard](scorecard.json) uses the unchanged five equally weighted 0–2
criteria from the [prior assessment](../scanner-maturity-source-followup-2026-11-29/README.md).
Cargo/Rust rises **5→6/10**, with behavior coverage **0→1**, for implemented bounded
source-to-stdout linkage beyond inventory and keyword co-location. Independent
review supports that interpretation. The increase does not come from test counts
or synthetic labels; empirical evidence stays 1 and release maturity stays 0.
Full native behavior, the dependency graph, selected builds and cross-file flows
remain unmodeled, so behavior stays below 2.

Other totals stay npm reference 8, Python 6, Actions 5, skills 5, Go 6, VSIX 5
and cross-surface Jev 5. Shell envelope metadata does not increase Actions'
already-partial behavior score. These are engineering judgments, not detection
accuracy, safety probabilities, independent audit or an overall average.
All expanded layers remain unpublished and installation approval remains false.

## Original-source corpus limits

No real malicious source was rescanned under this new build. The earlier
[frozen source baseline](../labelled-source-baseline-2026-11-30/README.md) remains
unchanged: five Actions selections, two scanned REVIEW results and three unrun;
seven Cargo candidates unrun. Those are earlier-runtime observations and cannot
be presented as closure under this candidate.

A bounded follow-up read of the [official Rust incident post](https://blog.rust-lang.org/2026/08/20/supply-chain-attack-on-arrayref/)
confirmed removal chronology but supplied no original archive checksum or full
source commit. It does not authenticate later same-version bytes. No new Cargo
archive was fetched, substituted or promoted to available source. The new private
metadata receipt is pinned in the manifest without modifying frozen selections.
