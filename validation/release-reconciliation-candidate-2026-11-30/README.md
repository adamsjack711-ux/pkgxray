# Release reconciliation and unpublished 1.6.0 checkpoint

This aggregate checkpoint separates the published-line reconciliation from the
subsequent version candidate. It records local engineering checks, not a
publication, installation approval, detection-accuracy estimate or maturity
increase. Historical frozen source/evidence remains unchanged.

| Source revision | Metadata | Checks actually performed |
| --- | --- | --- |
| `656d8543e487674956ac0d0e23f64d99991b59e7` | Local reconciled 1.5.3 candidate | Full suite: **1,913 pass, zero fail, five skip** (1,918 total). Core/artifact 108 and Jev/expanded 177 focused checks passed; the separate CLI port passed 36. Lint and the 88/180/20 synthetic regression gates passed. These groups overlap and are not independent observations. |
| `73656012e60643163a165fcee72db68b636d95a3` | Unpublished 1.6.0 candidate | Focused version/docs/CLI/surface/pack-helper suite: **41 pass, zero fail, one optional online-docs skip** (42 total), including four version-policy regressions. Lint and the trusted public-MCP build passed. The 656 full-suite result is not relabelled as a full run of this revision. |

The reconciliation preserves the published modular auditor/CLI and upstream
security fixes while adding the expanded scanner paths. Candidate package,
Registry descriptor and service metadata are 1.6.0; verified published CLI pins
remain 1.5.3. This does not replace the published npm 1.5.3 artifact.

## Actual packed artifacts

Both actual packed checks passed from clean committed checkouts. Each has 30
explicit runtime-module checks, 23 CLI checks, three primary MCP children, two
Cargo library checks, one pinned-Action library check, three declared-flow SDK
checks, four Rust control-flow SDK checks and six Actions input-flow SDK checks.
These are inert synthetic fixture checks, with no live Jev, external requests,
installation or target-code execution. Separately bounded trusted archive
utilities are part of the library harness, not target execution or an OS sandbox.

| Candidate | Source and packed build ID | Archive SHA-256 | Bytes / files |
| --- | --- | --- | ---: |
| Reconciliation | `e5f002c862b8526b4d5c926f0caf017d19c33a827940de6c41c78a2fcd6ef4a8` | `ddedef17bb6b0f915f877417060112fd448e8dd4197cfbd241719f37d7c42447` | 675,920 / 208 |
| 1.6.0 | `00afba6f3ed115e02a44faa622c95e865b3918034801e7e02407883b2c46597b` | `313843426eebe8986affb919d8b40b04dc39d41aa6263ffacaaa38d835687b77` | 676,034 / 208 |

A retained second pack matched each primary archive digest exactly. All **27**
modular auditor/CLI files matched source bytes: 23 auditor modules and four CLI
files. The actual extracted-runtime checker additionally passed Compose REVIEW
without installation approval, bundle help/range/missing-bundle refusal, and both
MCP launchers with inert SAFE/BLOCK evidence.

The reconciliation's first supplemental driver assumed npm's JSON was an array;
this npm returned a keyed object. That attempt failed before extraction/scanner
invocation and remains retained privately. A corrected second attempt used the
same source and exact archive and passed. It is one selected artifact with a
failed attempt and a retry, not two independent compatibility cases.

## Retained failure and pending checks

After merging the candidate, the first main run at
`eaf71cbb55495e8239bf6afecca7e90fdc3191c1` had **1,914 pass, three fail and five
skip** (1,922 total). The three failures were legacy documentation assertions
comparing published installation commands against the candidate package version.
That attempt is not represented as a passing full gate. A documentation-test-only
correction at `6bddad9d20898db838c43053227080400b74e9e8` then passed **1,917 tests,
zero failures and five skips** (1,922 total, 32.534 seconds), plus 14 focused
documentation tests. Lint passed. Git comparison confirms no candidate runtime
or packaged-content changes; the 736 packed artifact is not relabelled as a new
pack of the later test-only revision. Both full-run attempts remain retained.

Observed packed checks used **darwin/arm64, Node v26.8.2**. They do not certify
all configured OS/Node jobs. The [prospective interface/platform matrix](../../docs/scan-surfaces.md#candidate-platform-and-interface-matrix)
and [operator runbook](../../docs/experimental/actions-cargo-operations.md)
retain POSIX archive-SDK and unsupported-runtime limits. The
[unchanged rubric](../../docs/experimental/maturity-target.md) receives no point
from a version, pack or synthetic pass. Original cases, labels and historical
per-case results were not opened or transferred to these builds.

[Summary](summary.json) contains fixed aggregate counters and boundaries;
[manifest](manifest.json) binds its SHA-256 and source revisions. No private
paths, source bodies, labels or per-case identities are included.
