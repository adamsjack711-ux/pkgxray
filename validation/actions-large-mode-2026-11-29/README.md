# Explicit large Actions entrypoint scope

Three previously pinned public Actions captures were scanned using the new
**explicit opt-in** `inspectLargeEntrypoints:true` scope. All three completed
with REVIEW; no scan errored and no high/critical finding occurred. Snapshot
pins matched the original captures before and after scanning. The default mode
and its original [coverage diagnosis](../actions-coverage-followup-2026-11-29/README.md)
remain unchanged.

This deliberately broadens collection. It is not a same-scope detector accuracy
improvement and does not imply that prior REVIEW holds were false positives.
Controls remain unlabelled; no malware recall, false-positive or safety rate is
inferred. No selected input was replaced.

| Observation | Default baseline | Explicit large scope |
| --- | ---: | ---: |
| Scanned source files | 29 | 34 |
| Skipped reference attempts | 7 | 1 |
| Distinct large entrypoint files inspected | 0 | 5 |
| Large-entrypoint bytes inspected | 0 | 14,313,790 |
| REVIEW decisions | 3 | 3 |

Six previously oversized main/post reference attempts map to five distinct
bundles; the duplicated reference is collected once. All five complete-file
hashes, byte sizes, repository snapshot pins and runtime/source identities are
recorded in [summary.json](summary.json). The one remaining omission is the
runtime-created checkout directory, which was not fetched or synthesized.

Each invocation used the separate hard limits: four MiB per large file, eight
MiB total and eight files. The three controls separately respected these limits;
the table's byte total sums all three invocations. Workers used the 15-second
analysis deadline, 256-MiB old heap, 32-MiB young heap, one-MiB output bound and
two-worker admission policy. No timeout, worker failure or budget omission
occurred in this cohort.

Successful inspection means the existing bounded static text/JavaScript
heuristics received the full acquired bytes. **It does not mean complete
JavaScript semantics.** Every large source exceeds the existing one-MiB
flow/execution-graph boundary, and five `flow-analysis-gap` plus five
`unresolved-runtime-execution` findings remain. Environment/network observations
are review evidence, not adjudicated malware. Every combined coverage flag
remains false and no installation authority is granted.

The run used clean source `ced42a17c4875c8e96eb67686542e5e9492f65d1` and build
`63ac58e0397bea5fb628ae82d4d7d7a0fe4d00f3d4c7f655fe766440152c0b76`.
The original baseline retains its earlier source/build identity. The private
recipe performed a pinned local plan before the scan, called the actual
`scanGithubActions` API with `inspectLargeEntrypoints:true` and a 45-second
abort signal, then planned the same captures again. Stable reads and pre/post
snapshot observations do not claim an OS-level atomic multi-file freeze.

No remote acquisition, vulnerability enrichment, target build, package install,
source evaluation, Jev call or upload was requested. Source payloads, raw
source-bearing findings, captures and the acquisition/scan recipe remain private;
the public evidence binds their exact byte hashes and aggregates observations.
The API and its bounds are documented in [Actions scanning](../../docs/actions-scan.md).

Regression validation: 44 Actions tests passed, including seven new large-mode
tests for full-byte identity, duplicate references, real minified text with an
inert exfiltration pattern, binary/link/budget exclusions, deadline preservation
of existing BLOCK, cancellation/admission, public redaction and Jev preview/
mocked probability invariance. Repository lint passed. These fixtures establish
contracts and bounds, not independent security accuracy.
