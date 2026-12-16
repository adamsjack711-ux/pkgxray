# Source-analysis engineering maturity follow-up

This new dated manual assessment uses the same five equally weighted 0–2
criteria as the [prior scorecard](../scanner-maturity-followup-2026-11-29/README.md),
whose files remain unchanged. These are **engineering judgments out of ten**, not
detection accuracy, safety probabilities or an independent security audit.
Older reports remain snapshots of their own assessment time and source build.

| Layer | Input | Behavior | Evidence | Engineering | Release | Total | Prior |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| npm reference, established published baseline | 2 | 1 | 1 | 2 | 2 | **8** | 8 |
| Python wheels/source checks | 2 | 1 | 1 | 2 | 0 | **6** | 6 |
| GitHub Actions | 1 | 1 | 1 | 2 | 0 | **5** | 5 |
| Agent skills/plugins | 1 | 1 | 1 | 2 | 0 | **5** | 5 |
| Selected Cargo/Rust artifact path | 2 | 0 | 1 | 2 | 0 | **5** | 5 |
| Go inventory, selected artifacts and source linkage | 2 | 1 | 1 | 2 | 0 | **6** | 5 |
| VSIX update adapter | 1 | 1 | 1 | 2 | 0 | **5** | 5 |
| New cross-surface Jev layer | 1 | 1 | 1 | 2 | 0 | **5** | 5 |

The Go behavior increase credits the implemented
[bounded source-link pass](../../src/go-source-signals.js): exact standard-library
imports/aliases and whole-environment values are linked through serialization
and a reader into an HTTP POST body in a supported straight-line whole-file
subset. Unsupported syntax, shadowing, mutation, truncation, resource bounds and
source-role conflicts abstain. This is partial behavior analysis beyond
inventory or keyword co-location. The increase comes from that implemented
capability, **not** from passing synthetic fixtures or repeating public controls.
Independent code review supports this interpretation of the unchanged rubric.

Behavior does not reach 2: no compilation, build selection, reachability,
cross-file execution, completed transport, full native semantics or resolved
graph is established. nativeBehaviorModeled remains false. Go input2 is scoped
to its supported optional public-proxy checksum/identity path, not publisher or
checksum-database authentication and not every inventory-only invocation.

Cargo's custom build-source admission improves collection and context, not Rust
behavior modeling, so its behavior remains 0. The same five archived controls
remain five unique unlabelled inputs despite capture/replay. They contain zero
positive declared build references. Three public Go source controls produced
zero new signal matches and are not independently certified benign. Neither
these controls, the live one-candidate advisory lookup nor synthetic library
cases justify empirical evidence 2. The advisory lookup acquired no malware
bytes, and its two matching records concern one dependency.

Engineering remains 2 within the declared supported bounds; canonical-root,
permission utility, cancellation and inherited-pipe fixes do not make the
scanner bug-free or independently audited. All new layers remain unpublished at
release 0. npm release 2 describes the established reference baseline, **not** the
new candidate, fixes or adapters. No overall average or safety percentage is
computed.

Historical detection limits remain explicit. Eight earlier malicious-source npm
controls yielded seven REVIEW holds, zero BLOCKs and one archive error. Two
original Actions inputs yielded one scanned REVIEW and one unavailable original;
collection later improved without a malicious BLOCK. These are **earlier-build
observations**, not current-build closure proofs. Three malicious-Cargo metadata
candidates remain unresolved and not run. The original live 19-case Jev below-threshold
and unscored cases remain visible alongside the correlated expanded eight-case probes;
no new live run or threshold calibration was performed.

[scorecard.json](scorecard.json) preserves components, changes, limits, source
identities and evidence hashes. The current runtime passed 1,558 tests with zero
failures and five existing skips, plus lint, static/adversarial gates and
seventeen-module/eleven-CLI/two-library package checks. The
[artifact-parity checkpoint](../cargo-artifact-parity-2026-11-29/README.md)
retains the initial package failure, fixes and successful guarded five-control
replay. These implementation results support declared engineering scope; they
do not measure real-world recall or safe installation. No new scan or live
request was needed to produce this assessment.
