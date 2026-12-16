# Conditional workflow checkout/execution request graph

`src/actions-workflow-flows.js` adds an experimental, bounded configuration pass
for captured workspace workflow files. It connects a declared event, configured
job token request, checkout source request and the next supported workspace
script request. It does not execute Actions, resolve a checkout, read the
requested script or infer what source bytes that checkout would obtain.
This first increment does not establish behavior maturity 2 or empirical accuracy.

The private IR uses Maps for mappings and distinct sequence-item objects for
steps, with original source line identities. The reader preserves containers and
ownership, detects duplicate keys per mapping and rejects unsupported syntax
across the whole file. It is a deliberately small block-mapping/steps-sequence
subset, not full YAML validation. It supports ordinary single/double-quoted
scalars and literal `|` run blocks. Flow collections (except exact `permissions:
{}`), aliases/anchors, merge keys, tags, document markers, folded/chomped blocks,
unsupported indentation and malformed containers abstain. Run blocks and comments
cannot invent metadata. Job IDs must be literal valid identifiers; `__proto__` remains an ordinary Map key.
Literal blocks enforce their first nonempty content indentation, including the
leading empty-line rule, before command text is considered.

The first supported relationship requires:

1. One literal `pull_request_target` event, either scalar `on` or the sole empty
   event entry of a block mapping. Filters, other/multiple events and dynamic
   contexts retain explicit gaps.
2. A normal job requesting `ubuntu-latest`, `ubuntu-22.04`, `ubuntu-24.04` or
   `macos-latest`, without unmodeled job/workflow contexts.
3. A named `actions/checkout@` full 40-character lowercase Git SHA reference.
   This names an expected checkout interface; it neither verifies that action's
   implementation nor authenticates its publisher. Mutable references remain
   unknown to this pass, alongside the existing mutable-reference findings.
4. An exact PR `head.sha` expression with omitted repository or exact
   `github.repository`/`github.event.pull_request.head.repo.full_name` expression.
   PR `head.ref` and `github.head_ref` require the exact head repository expression;
   a branch name in the base repository does not identify a fork's PR head.
   Unknown literal/dynamic repository bindings abstain. Only ref, repository,
   path, literal persist-credentials and bounded literal fetch-depth inputs are
   supported; other checkout inputs hold the relationship.
5. Default checkout path, exact `.`, or a bounded portable relative path, followed
   by the next supported executable step requesting a script beneath that same
   lexical workspace path. Commands are exactly one literal `bash`, `sh`,
   `python3` or `node` plus one compatible script pathname, or a direct `./` shell
   script pathname. Absent shell uses the requested standard POSIX runner's
   normal default; explicit shell is only `bash`/`sh`. No command flags,
   additional arguments, substitutions, variables, compound commands, inline
   code or working-directory inference is supported. Ordinary shell comments
   are allowed, but GitHub expressions anywhere in actual run text hold the
   command, including inside a shell comment. YAML comments are not run text.

Permissions are **configured requests**, never effective grants. Job permission
configuration replaces the workflow request. Explicit maps set unlisted scopes
to none; empty `{}` requests none; missing configuration stays unknown. A null
`permissions:` value is unsupported, not an empty map. Any present workflow
permission configuration is validated even when a job supplies its own override. OIDC issuance is separate
from repository token access. Actual grants also depend on external defaults,
organization/repository policy and event restrictions, which are unobserved.
The source of these configuration semantics is the official
[workflow permissions documentation](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#permissions).

Every later recognized checkout replaces the current request state; a base or
unrecognized ref resets the PR relation. Unknown actions/commands, guarded steps,
environment fields, startup bindings, custom shells, working directories and
unmodeled contexts kill or hold the relationship. A run step also consumes the
state because its mutations are not modeled. Reusable jobs, matrix/needs,
containers/services, defaults, environment protections, conditions and unknown
job fields are not inferred. Separate jobs, different checkout paths and
unrelated PR-ref declarations cannot be merged. Duplicate/invalid step IDs hold
the job. This is configuration linkage under ordinary platform/runtime bindings,
not a certification that prior execution could not modify the runner.

A PR-head checkout request changes which bytes would occupy the workspace.
Captured **base snapshot scripts must not be read or re-labelled as those PR
bytes**. The pass reads only workflow text and emits conditional medium REVIEW
facts. It does not add runtime provenance to those scripts, follow filesystem
paths, upgrade existing severities or clear existing findings. Other engine
BLOCKs remain authoritative. Installation remains unauthorized.

The integration supplies only the authoritative workflow roles from the existing
collector. `sourceContext: "action-repository"` excludes maintenance workflows
entirely. Standalone action metadata, docs/examples and action-repository source
cannot acquire consumer-workflow authority from this pass.

Facts contain original file/line citations, fixed configured-permission/scope/
interpreter enums and SHA-256 hashes of lexical checkout/script paths. No raw job
ID, path, expression, requested source body or generated excerpt is put into new
metadata. `sourceCoverage.workflowFlows` contains capped status/gap counters and
fixed false `actualGrantsResolved`, `requestedSourceBytesVerified`,
`conditionsResolved` and `executionObserved` flags. Public MCP/cohort projections
discard unknown fields and retain invalid/missing counters as null. Historical
coverage with no field remains absent.

Fixed ceilings are 100 selected workflow files, 256 KiB per file, 4 MiB total,
64 jobs, 256 steps and 2000 parsed nodes per file, mapping depth 32 and 256 facts
across a pass. Overflow rejects the affected whole file's facts, never a successful
prefix. Earlier independent files can retain their facts with the omitted file
recorded as a budget gap. Unknown jobs/steps retain explicit gap enums. Complete
workflow/source/execution coverage is always false.

Tests use inert workflow text and temporary base-snapshot decoys. They cover
permission override and null/default distinctions, checkout rebinding, separate
jobs/paths, conditions and unknown contexts, parser/sequence/duplicate ownership,
logging and options, resource overflow, source-context exclusion and source-free
projection. Original-only Jev preview leaves the complete static report and the
actual authorization policy unchanged; it does not request a model response or
inspect a requested PR script. No real/private/reserved source was inspected or evaluated.
