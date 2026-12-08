# Experimental scan surfaces

These development scanners inspect local artifacts and report cited findings.
They never execute project code or authorize installation. All new surfaces
retain mandatory behavioral REVIEW holds; existing blocking evidence stays BLOCK.
They are not included in the verified published 1.5.3 archive. This checkout prepares an
unpublished 1.6.0 candidate; its version is not publication or installation authority.
The [Actions/Cargo operator runbook](experimental/actions-cargo-operations.md)
records safe configuration, platform evidence and update/rollback requirements;
it is a preparation plan, not a release receipt.

## Candidate platform and interface matrix

This is the prospective **1.6.0 candidate** scope. Verified published npm 1.5.3
installation commands remain unchanged; do not request unpublished 1.6.0 from
npm to use these examples. Source-tree examples below use the trusted checkout.
The package declares Node >=18; configured CI/platform jobs are not evidence
that a particular candidate passed on every OS or Node version.

| Surface | Candidate interface and input | Platform and authority boundary |
| --- | --- | --- |
| Python wheels | PyPI guard selection via `--pypi-artifact wheel`, or wheel SDK inspection; exact selected wheel/RECORD checks | Bounded ZIP/text subset; no Python interpreter, installation, native extension or complete behavior claim. |
| Local Actions | `scan actions`, SDK, opt-in local MCP; workflow directory or supported action root | Local bounded reads only. Remote actions and requested workspace revisions are not silently fetched. Full dependency/runtime behavior stays unresolved. |
| Pinned root Action | Trusted SDK only, full revision plus externally pinned archive SHA-256/raw Git proof | Initial archive SDK is POSIX-only; no CLI/MCP transport, proof or executable override. Selected bytes do not authenticate a publisher or prove execution. |
| Skills/plugins | `scan skills`, SDK, opt-in local MCP; instruction/plugin directory | Literal command references share collection guards. Unsupported languages, dynamic commands and remote contents remain gaps; no agent is run. |
| Cargo/Rust and Go | `scan rust-go`, SDK, opt-in local MCP; directory or supported manifest/lock/checksum file | Default source collection does not download dependencies. Explicit artifact verification is bounded and separate. Native compilation, selected graph/build/feature behavior and external crates remain unresolved. |
| Cargo artifact acquisition | Explicit `--verify-artifacts` or SDK; exact Cargo.lock registry pin | Supported release scope is POSIX trusted tar/permission utilities. Windows archive extraction is not claimed by this candidate; errors/omissions must remain visible. |
| Go artifact acquisition | Explicit `--verify-artifacts` or SDK; eligible exact go.sum archive assertion | Fixed public Go proxy and conservative ZIP/path subset; no arbitrary proxy or checksum-database/publisher authentication claim. |
| VSIX update comparison | `scan vsix --baseline`, SDK, opt-in local MCP; selected before/after archive pair | Offline bounded comparison; no extension installation/loading or publisher-trust inference. |

Local MCP requires `PKGXRAY_SURFACE_SCANS=1` and narrow operator-approved
`PKGXRAY_MCP_ALLOWED_ROOTS`; file approvals do not grant their parent directories.
Proofs, SDK transports and source-role authority are not MCP input fields. These
experimental routes do not become hosted HTTP or browser acquisition endpoints
merely because the local package includes them.

Human `scan rust-go` and `scan actions` output places compact semantic-coverage
counters beside the risk grade when valid metrics are available. Rust counters
distinguish selected files accepted by the source subset from attempted reads and
source facts. Actions input-flow counters describe files that reached the parser and roots
attempted, including parser failures. At most three controlled reason types are
shown. Grades describe reported findings; source coverage and installation holds
apply separately. Go-only scans with no eligible Rust files omit the Rust line.
JSON, SDK results, findings, grades and authorization meanings are unchanged.

Local `--format json` and full SDK results contain captured source: keep them
private. Remote MCP projections remove source-valued detail and retain bounded
coverage counters. Jev preview is keyless and does not upload; live review needs
explicit operator opt-in and sends sampled original source/filenames. No decoded
shell stage, generated replacement or private evaluation case is required for
Jev. Experimental surface static reports and installation holds remain unchanged
by Jev responses, failures or low scores.

The [platform/operator runbook](experimental/actions-cargo-operations.md) states
which actual platform checks are needed before a support claim. The
[existing rubric](experimental/maturity-target.md),
[current maturity pointer](../validation/current-maturity.json) and historical
[evidence index](../validation/README.md) retain their original scope; none is
relabelled as an evaluation or release of this new candidate. No new score or
accuracy claim follows from this matrix, version or packed smoke.

## Python wheels

```sh
node bin/audit.js guard pypi:six@1.17.0 --pypi-artifact wheel --jev-review-dry-run
```

The existing PyPI guard defaults to a supported `.tar.gz` source distribution,
falling back to a wheel when no supported sdist exists. `--pypi-artifact wheel`
selects one wheel even when an sdist is available; `sdist` requires an sdist.
Wheel selection prefers a `none-any` wheel and otherwise uses the first available
wheel. It does not select for the current Python/platform, inspect every release
artifact, compare wheel versus sdist, or follow wheel dependencies.

Downloads retain the existing PyPI host restrictions and registry SHA-256 check.
ZIP extraction preserves archive-relative paths inside a new private quarantine;
it does not spread files into site-packages, install scripts, import modules,
or run a Python interpreter. Stored/deflated single-disk ZIP32 is supported.
Limits are 64 MiB compressed, 256 MiB expanded, 64 MiB per member and 20,000
entries. Encryption, ZIP64, links, special files, unsafe/colliding paths,
inconsistent headers, overlapping/unlisted data and CRC mismatches are rejected.
Unsupported or malformed archives fail the scan rather than receive approval.

The wheel's top-level `.dist-info/METADATA` identity must match the requested
package/version, and `WHEEL` must declare version 1.0. Identity headers are
case-insensitive; duplicates and folded identities are refused. Version matching
is conservative and exact. The registry digest binds which bytes were scanned.
The guard also requires RECORD consistency: every non-signature member must
appear exactly once, with a supported SHA-256/384/512 hash and matching decimal
size; RECORD itself has empty hash/size fields. CSV names are matched exactly
against the validated archive inventory. RECORD text is capped at 8 MiB.
Legacy RECORD.jws/RECORD.p7s files are surfaced as unverified signatures and must
not be listed in RECORD. These internal, package-authored hashes do not
establish publisher trust. PEP 740 attestations are not added. Guard assessment
checks expose `wheelRecord: "verified"` only after every member hash passes.
Malformed or mismatching records stop the guard before source/Jev review.

Python source, wheel metadata, entry points, `.pth` and `.start` text reach the
existing text checks and optional Jev selector. Native/bytecode payloads, startup
configuration and bundled scripts receive explicit coverage holds. A narrow Python
source pass now flags supported directly nested decoded/fetched inputs to
`exec`/`eval`, with conservative abstention for shadowed/ambiguous names, strings
and unsupported syntax. Potential startup hooks are qualified by location and
interpreter uncertainty. [Exact source-signal subset and bounds](experimental/python-behavior-signals.md).
Full module semantics, import resolution, general dynamic execution and
credential/network data flow remain unmodeled. A complete byte collection is
not complete behavior analysis. The hold applies even to wheels containing no collected `.py` files.

## Local workflows, skills, Rust/Go and VSIX updates

A separate experimental [pinned root-Action SDK](experimental/actions-pinned-artifact.md)
accepts a full public GitHub revision, external archive SHA-256 and raw Git proof.
It enforces repository-only context and selected-byte verification. This is a
trusted library API, not a new CLI/MCP acquisition route, and it never approves
installation. Ordinary local scans below do not acquire that verification.

```sh
node bin/audit.js scan actions /path/to/project --jev-review-dry-run
node bin/audit.js scan actions /path/to/project --inspect-large-entrypoints --jev-review-dry-run
node bin/audit.js scan skills /path/to/skill-or-plugin --jev-review-dry-run
node bin/audit.js scan rust-go /path/to/project --jev-review-dry-run
node bin/audit.js scan rust-go /path/to/go.mod --no-vulnerability-check --format json
node bin/audit.js scan rust-go /path/to/go.sum --no-vulnerability-check --format json
node bin/audit.js scan rust-go /path/to/go.sum --verify-artifacts --no-vulnerability-check --jev-review-dry-run
node bin/audit.js scan rust-go /path/to/rust-project --verify-artifacts --jev-review-dry-run
node bin/audit.js scan vsix /path/to/after.vsix --baseline /path/to/before.vsix --jev-review-dry-run
```

- **Actions:** scans `.github/workflows/*.yml` and `.yaml` with a bounded block
  mapping subset, checking mutable refs, write-all and explicit write/OIDC
  permissions, selected privileged PR-head checkouts, direct
  event interpolation and download-to-interpreter commands. Literal local actions
  and reusable workflows are traced within shared source limits; supported JS
  main/pre/post entrypoints, composite action declarations and Dockerfiles reach
  static analysis and Jev selection. A bounded declared-input AST extension
  connects supported bindings, relative CJS/ESM imports, mutation/control flow
  and four conditional sink roles; selected-action Git proof authority is
  SDK-only. [Scope and limitations](experimental/actions-input-flow-design.md).
  Remote actions, general package imports, container contents,
  unsupported YAML constructs and name ownership remain unmodeled.
  Explicit `--inspect-large-entrypoints` adds separate bounded large Node
  main/pre/post text inspection in an offline worker. Default limits stay intact;
  larger text does not remove the existing flow/runtime-analysis limits.
  A [conditional workflow request graph](experimental/actions-workflow-flows.md)
  connects supported PR-head checkout requests to the next literal workspace
  script command and configured token requests. It does not read or authenticate
  the requested revision's script, resolve actual grants or establish execution.
  A separate [workflow secret request-template reader](experimental/actions-workflow-secret-flows.md)
  connects supported declared environment mappings and same-step shell aliases
  to explicit curl body/header templates. Runtime bindings, secret availability
  and transmission remain unverified; unsupported shell syntax and file staging
  stay coverage gaps. These conditional medium facts retain REVIEW holds.
  [Actions scope and API](actions-scan.md).
- **Skills/plugins:** scans nested instruction files, supported bundled text and
  plugin/hook/MCP command declarations. It reuses the existing prompt-injection
  and JavaScript checks. It cannot determine every action an agent might take,
  resolve remote content, or model every script language. Literal bundled command
  targets receive a reference ledger and priority collection; unresolved commands
  stay coverage gaps. [Command reference subset](experimental/skill-command-references.md).
  Secret-path exclusions,
  unreadable/unsupported files, links and budget omissions remain visible.
- **Rust/Go:** parses ordinary Cargo v3/v4 registry pins, declared `go.mod`
  minimum requirements and Go checksum inventory,
  queries OSV by default, and highlights build/configuration/cgo/generation
  surfaces. When `go.mod` is present, queries use eligible minimum-requirement
  candidates and retain unmatched `go.sum` records as separate inventory.
  Replacement, exclusion, workspace and unsupported syntax leave identities
  unresolved. Explicit `go.sum` scans retain inventory semantics: candidates can
  be stale or metadata-only. Neither mode proves selected versions or symbol reachability.
  Default scans do not download dependency artifacts. Explicit `--verify-artifacts`
  downloads selected public Cargo/Go archives, verifies exact Cargo.lock SHA-256
  or go.sum archive h1 assertions and supported root identities, and inspects
  bounded source. Supplied separate Go metadata h1 assertions are also checked.
  Go uses only its fixed public proxy under a conservative ZIP/path subset;
  checksum-database authentication and native semantics remain unresolved.
  A bounded Go source reader recognizes a narrow whole-environment-to-HTTP POST
  chain under ordinary standard-library semantics. Its separate coverage ledger
  does not establish compilation, reachability or completed network activity.
  Supported local and verified-artifact root Cargo build-source references share
  existing collection limits; unresolved or refused targets stay explicit gaps.
  Native source context cannot suppress independently selected Go evidence.
  [Declared Cargo source roles](experimental/cargo-declared-source-flow.md) bind
  supported build and procedural-macro entrypoints to fully captured manifest
  and source hashes before adding typed Rust flow facts. These conditional
  REVIEW facts do not establish build selection, invocation or execution.
  [Bounded Rust control/call flow](experimental/rust-cfg-flow.md) adds scoped
  mutation, branches, same-file helpers and conditional stdout, file-write and
  Command-argument launch relationships. Unknown syntax, type/move conflicts and
  exhausted budgets abstain; native/external-library and graph holds remain.
  No build tools or target code execute.
  [Rust/Go scope and API](experimental/rust-go-scans.md).
- **VSIX updates:** reuses the existing offline comparison core on a before/after
  archive pair. The adapter preserves static comparison identity, floors prototype
  SAFE to REVIEW, preserves BLOCK, and optionally samples before/after source for
  Jev outside the offline workers. It does not install/load an extension or verify
  publisher trust. Full raw prototype diffs/manifest values are omitted from the
  remote result. [VSIX/Jev boundary](experimental/vsix-jev-adapter.md).

CLI exit codes are 2 for BLOCK, 3 for REVIEW or an incomplete scan, and 1 for
invalid arguments. These scans do not support converting a REVIEW into an
installation approval. `--format json` includes collected source and should be
treated as source material.

## Jev on every surface

Default scans do not call Jev. `--jev-review-dry-run` previews selected source
without sending it, and takes precedence if both Jev flags appear.
`--jev-review` explicitly sends the selected source and filenames to the existing
pinned TypeSafe endpoint/model using the existing operator key lookup. Excerpt
budgets, secret exclusions, request isolation, timeouts and failure redaction
are unchanged. Jev classifies prompt-injection attempts in sampled text; it does
not establish Python/Rust/Go safety or change static verdicts or authority.
[Full Jev contract and key setup](integrations/jev.md).

A committed 19-case cross-surface coverage probe is available without uploads:

```sh
node benchmark/jev-surfaces.js --dry-run
```

It reports selected markers, omitted windows/excerpt budgets and sensitive-source
exclusions separately; preview has no probabilities or accuracy metrics. API
failures with no returned excerpts mark exact marker coverage as unknown rather
than inventing a sampling miss. Explicit `--live` is limited to committed
synthetic strings and bounded API work. [Evaluation scope](experimental/jev-surface-evaluation.md).

These filesystem-backed scans are available through the CLI and opt-in
**local stdio MCP server**. Set trusted
`PKGXRAY_SURFACE_SCANS=1` to enable `audit_local_supply_chain_surface`, with
`surface: "actions" | "skills" | "rust-go" | "vsix"` and `targetPath` under the server's
operator-approved roots. Explicit Rust/Go manifest targets also require approval
for their containing directory, because source collection includes sibling files.
The tool follows the existing `audit` tool permission.
Rust/Go can set `vulnerabilityCheck: false` and explicitly request
`verifyArtifacts: true` for bounded Cargo/Go acquisition. VSIX uses `targetPath`
for the after archive and requires `baselinePath` for the before archive; both
must be regular files under operator-approved roots. Optional `jevReview: "preview"`
returns references, not source text; `"live"` also requires the existing trusted
`PKGXRAY_JEV_REVIEW=1`. Source maps, finding snippets and Jev excerpt text are
removed from MCP output. Callers cannot supply keys, endpoints or trusted test
options. One surface scan runs at a time per MCP process.

The trusted host binds collection to its selected canonical target and baseline.
Collectors reject detected path changes; bounded reads also check file identity.
These consistency checks do not provide an atomic filesystem snapshot or an OS
sandbox against concurrent filesystem changes.

The PyPI guard accepts `pypiArtifact: "auto" | "sdist" | "wheel"` alongside its
existing Jev option. The hosted MCP and website do not expose these local scans.
The original VSIX offline UI remains separate; its core is reused by the new adapter.

## Validation

```sh
node --test test/wheel.test.js test/wheel-record.test.js test/pypi-wheel.test.js test/actions-scan.test.js test/skills-scan.test.js test/rust-go-scan.test.js test/surface-scans.test.js
```

The expanded integration checkout passed 1,558 tests with five existing
optional/platform skips, repository lint, and the 88-case static benchmark gate.
The suite includes VSIX pair/root/redaction tests, Cargo checksum/archive/identity
checks, and offline validation-runner tests. The
[source-integrity follow-up](../validation/source-integrity-followup-2026-11-29/README.md)
records canonical/descriptor binding, MCP manifest-directory authorization,
truncated Go proof exclusions. The subsequent
[Cargo build-source checkpoint](../validation/cargo-build-sources-2026-11-29/README.md)
records scoped native references, language-context isolation and the
seventeen-module, eleven-case package smoke.
The [known-advisory integration check](../validation/cargo-known-advisory-2026-11-29/README.md)
tests live Cargo identity lookup separately from payload detection. The
[malicious-case metadata feasibility check](../validation/cargo-malicious-feasibility-2026-11-29/README.md)
retains three unresolved candidates as not run, with no source acquired. The
[retained five-control checkpoint](../validation/cargo-retained-five-2026-11-29/README.md)
recaptures the original five archive hashes and replays them with network access
forbidden, preserving identical projected results and REVIEW holds. The
[artifact-parity checkpoint](../validation/cargo-artifact-parity-2026-11-29/README.md)
adds bounded custom-target archive collection, positive extracted-library/Jev
preview cases and trusted utility cancellation checks, retaining the first failed
package attempt alongside the successful follow-up.

The [npm-style testing ladder](../validation/testing-ladder-2026-11-29/README.md)
also records 30 surface fixtures, the existing adversarial/former-holdout gates,
packed CLI/MCP checks, and pinned local-cohort execution. The
[provisional maturity scores](../validation/scanner-maturity-2026-11-29/README.md)
are engineering assessments, not detection accuracy. Use the
[captured-cohort guide](experimental/surface-cohort-testing.md) to prepare further
hash-pinned Actions, Skills, Rust/Go or VSIX samples.

The [public-cohort follow-up](../validation/testing-followup-2026-11-29/README.md)
adds nine real Actions/Skills/Go captures, three real VSIX update pairs, and five
exact-version Cargo controls. All selected scans retained REVIEW holds. Coverage
gaps remain, including one conservative Cargo manifest rejection. Python wheel
metadata reporting was corrected and checked against the same eight previously
recorded artifact hashes; the behavioral holds remain unchanged.

The subsequent [same-input coverage follow-up](../validation/coverage-followup-2026-11-29/README.md)
recovered 83 XML/XSD files in the public Skills captures and resolved the Cargo
multiline-description restriction for the same five archive hashes. All controls
retained REVIEW holds. VSIX omission categories now distinguish hash-only assets
from unsupported scripts and resource/format failures. The original baseline
records remain intact, including their earlier limitations.

The [runtime expansion checkpoint](../validation/runtime-expansion-2026-11-29/README.md)
records public Go h1 checks, optional large Actions source inspection, VSIX script
text, the runtime/dist regression correction, eight new live synthetic Jev probes,
and retained failed attempts. The
[follow-up maturity scores](../validation/scanner-maturity-followup-2026-11-29/README.md)
remain engineering judgments. One historical malicious Actions control still
received REVIEW and another original was unavailable; neither outcome establishes
successful malware detection.

Real-world checks are recorded separately from automated tests:

- [Eight public Python wheels](../validation/python-public-2026-11-29/README.md):
  registry/RECORD verification completed; all REVIEW, no high findings; one Python
  analysis-token bound. Controls are unlabelled, not accuracy ground truth.
- [Live 19-case Jev synthetic pass](../validation/jev-surfaces-2026-11-29/README.md):
  31 requests, one sampled injection below the unvalidated 0.8 threshold, three
  unscored selection/privacy probes. Static authority unchanged.
- [Historical third-party source check](../validation/external-static-2026-11-29/README.md):
  seven malicious-labeled REVIEW holds, zero BLOCK, one extraction-bound rejection.
  REVIEW is not a confirmed malware detection. Per-case malicious details are private.
- [One public Cargo artifact](../validation/cargo-artifact-2026-11-29/README.md):
  exact registry/checksum/manifest consistency and bounded source collection;
  semantic REVIEW retained. One unlabelled control does not establish accuracy.


Tests use inert fixtures and mocked Jev/OSV transports. They establish integration,
resource boundaries and unchanged authorization, not detection accuracy. A manual
public `six==1.17.0` wheel scan exercised acquisition, all five RECORD member
hashes, static checks and Jev preview; no source was uploaded to Jev for that check.

Format references: [wheel specification](https://packaging.python.org/en/latest/specifications/binary-distribution-format/)
and [Python startup files](https://docs.python.org/3/library/site.html).

The [current source-analysis maturity snapshot](../validation/scanner-maturity-source-followup-2026-11-29/README.md)
credits Go partial behavior coverage at 6/10; other components remain unchanged.
These are manual engineering judgments, not detection accuracy or installation
approval. Older scorecards and their historical gaps remain intact.
