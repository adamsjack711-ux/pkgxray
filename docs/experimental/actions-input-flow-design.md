# Actions invocation and JavaScript value-flow design

This is the prospective design for the next Actions behavior-analysis slice.
It is committed before implementation. The slice is not implemented by this
record, and completion does not automatically establish behavior maturity 2.
The unchanged [maturity target](maturity-target.md) requires independent assessment
of substantial connected configuration/source behavior, separately from empirical
evidence, engineering regressions and published operational maturity.

## Intended connection and threat model

Connect an invocation's configured input origin to its declared JavaScript Action
input, original captured runtime source, lexical bindings/control flow and an
explicit sink argument role. This extends the current checkout/execution
**request** graph into source value flow. It must not mistake captured base
snapshot code for requested PR-head bytes, infer execution from a request,
classify all inputs as attacker controlled, or authenticate a publisher.

The entire declared slice includes input/default binding, lifecycle roots,
mutation and branch handling, bounded local function/import contexts, and every
sink family below. A first exact-pattern implementation or one additional
REVIEW finding does not complete the slice. Unsupported regions stay gaps.

Supported runtime metadata is JavaScript `runs.using: node20` or `node24` with
literal captured main/pre/post paths. Existing source/proof/worker boundaries
remain in force. Source identity and source behavior are different assertions.
No target program, compiler, action, installer, subprocess or network operation
is performed by this analysis.

## Authority and source context

A collector-owned opaque context records metadata/runtime identities, exact
captured source hashes, lifecycle roles and configured invocation bindings.
Only the actual stable/no-link capture path creates these records. Serialized
sourceCoverage, raw audit JSON, a package's manifest fields, or public hashes
alone cannot create a private identity/profile or clear existing findings.
The trusted in-process helper is not a sandbox against arbitrary hostile JavaScript
callers. Public scanner inputs do not accept a serialized authority override.

- In `action-repository` context, inputs come from an unknown caller. A literal
  metadata default alone does not make the caller origin known or clean: a
  caller may override it. Conditional input-to-sink source relationships can be
  described without an attacker or secret origin claim.
- In `workspace` context, bind an exact local action invocation only when its
  source identity is actually the captured workspace identity. A runner does not
  start with our captured files: a local `uses: ./action` alone establishes no
  captured-runtime binding. A resolved invocation edge requires the actual private
  Git verifier handoff for the expected full revision and every selected metadata,
  runtime and imported source identity, plus a preceding supported checkout
  requesting that same literal full revision in the captured workflow repository
  context. Public `sourceCoverage.gitObjectIntegrity` is never that handoff.
  A PR/dynamic/different/default/mutable checkout or later unknown mutation kills
  the identity relation. Mere local path coincidence is insufficient. Unsupported
  source epochs remain gaps. Without this verified binding, captured action code
  can still be analyzed with UNKNOWN caller origins and an explicit unresolved
  invocation; workflow event/secret origins must not be promoted into it.
- A remote invocation requires a privately verified captured artifact descriptor
  matching its full revision and selected original source identities. No JSON
  descriptor, repository name or claimed checksum supplies this authority.
  Attaching remote descriptors is explicitly deferred until a concrete private
  verifier handoff is reviewed; it is not silently considered supported by the
  initial local implementation. No remote acquisition is added by this pass.

Workflow/job/step environment or startup overrides whose interaction is unknown
hold the relevant binding. Unknown invocation/identity is not converted to a clean
value. Main, pre and post are separate lifecycle roots; unmodeled pre-if/post-if
conditions do not establish unconditional reachability. A local source edge and
a resolved invocation edge must be reported separately when only one is known.

## Separate selected-action verification seam

The stable captured workflow configuration need not belong to the same Git
revision it requests. Requiring a workflow to contain its own commit SHA would
make ordinary literal same-revision checkout binding self-referential. Keep
configuration source identity separate from runtime selection identity.

The proposed SDK-only paired options are `expectedActionGitRevision` (external
lowercase full 40-hex revision) and `actionGitObjectProof` (the same bounded raw
commit/tree proof schema). The collector, not a caller path list, derives the
selection from actual action-role metadata, collected JavaScript runtime
references and privately captured import candidates. Workflow files and
ambiguous dual-role files are excluded. Snapshot/preflight the raw proof before
any asynchronous collection, then verify every selected original byte before
classification, workers or Jev. The actual verifier return object supplies the
private identity handoff; public coverage does not.

Existing `expectedGitRevision`/`gitObjectProof` all-source verification remains
unchanged. The selected-action proof authenticates none of the workflow text;
workflow configuration retains its separate stable-capture SHA-256. A configuration
snapshot at revision B can request literal runtime revision A while selected
metadata/runtime/import bytes verify at A. Supported default-path, current-
repository checkout requests of A can then establish the conditional local
invocation binding. Other/default/dynamic/PR revisions, unknown mutation or
unsupported repository/path mapping kill the link. Without the real selected
proof, callers stay unknown. Remote descriptor attachment remains separately
deferred and no acquisition is added here.

Other surfaces reject these options. CLI/MCP schemas gain no raw proof parameter.
Public selected-action integrity metadata has a fixed separate scope and capped
counts; workflow authentication, publisher authentication and whole-repository
verification stay false. No raw proof enters source excerpts or model state.

## Input and origin semantics

Validate exact declared input IDs, duplicate metadata, normalized environment-key
collisions, defaults and caller `with` ownership using the existing strict
mapping/sequence IR. Do not grant authority from an input-like key in an unrelated
mapping, string, comment or example.

For JavaScript Actions, the supported platform input environment mapping
uppercases input IDs; hyphens remain part of the key. Composite actions do not
automatically receive these `INPUT_*` variables. A required input does not itself
enforce a missing-input runtime error. These distinctions are documented in the
official [metadata syntax reference](https://docs.github.com/en/actions/reference/workflows-and-actions/metadata-syntax).

Keep configured origins separate: literal/default, exact named untrusted event
expression, exact secret-context expression and unknown caller/expression. Missing
inputs/defaults remain unknown unless a supported invocation binding establishes
the configured value. Never acquire or retain a real secret value. Never guess
an origin from an identifier such as `token`, from a marker, or from an arbitrary
expression containing a familiar substring.

Read supported sources from unshadowed, unrebound `process.env.INPUT_*`, including
literal computed property keys. Actual source AST may establish a helper's input
read through supported local calls. A bare `@actions/core` import or object method
named `getInput` does not establish the implementation or dependency identity.
Follow captured relative/bundled implementation when modeled; otherwise retain
an external-toolkit/import gap. Any later toolkit API model requires an explicit
reviewed dependency-identity/contract boundary. No node_modules crawl is added.

## AST and control-flow slice

Reuse vendored Acorn and the bounded scope, alias, state-copy and branch-join
concepts in `flow-analysis.js`. Its existing generic SECRET/REMOTE/ENV behavior
must remain unchanged. Actions origin sets and sink argument roles must not be
collapsed into a new global mutable tag or inferred from the generic `shell`
method classification. A shared evaluator refactor requires a separate default
behavior regression gate.

Model literal strings, string concatenation/templates, lexical declarations,
assignments, aliases, supported destructuring/object fields, returns, if/else and
bounded first-order local function arguments/returns. Literal replacement kills
old input provenance. Literal-dead branches do not contribute a sink edge. Unknown
branches join possible origins with a may-flow label, not a definite-execution
claim. Keep binding mutation, scope shadowing and branch-local states distinct.
No validator/escaping function is assumed to sanitize input from its name.

Unknown calls/callback contracts, dynamic imports/property operations, eval,
prototype mutation, process/require/module/API rebinding, unresolved recursion or
work limits produce relevant gaps. They cannot silently return a clean value or
leave a previously trusted API/source binding intact. Unknown process/API
rebinding abstains the affected region. Do not compose values across unrelated
functions, lifecycle phases or source snapshots by textual proximity.

Collect only supported literal relative imports using AST and the existing
stable/canonical/single-link/no-escape source reader and shared source/depth/byte
budgets. Comments, shadowed loaders, dormant text and arbitrary module names do
not establish runtime import provenance. Missing imports and dynamic bundler
loaders remain explicit gaps. The existing 1 MiB per-file flow boundary and
normal/large source budgets are retained; larger acquired text is not reported
as having complete AST flow coverage. No budget increase to fit a control.

## Sink argument roles

All these families belong to the declared slice:

1. Shell command strings passed to `node:child_process.exec`/`execSync`, and
   supported `spawn`/`execFile` forms with statically validated `shell: true`.
2. Executable-path selection, separately from ordinary argument-array data.
3. Explicit interpreter code arguments, including bounded literal `sh`/`bash -c`,
   `node -e`/`--eval`, and `python3 -c` forms. Shell-false does not make these
   interpreter code positions ordinary data.
4. Sensitive-origin values entering supported outbound request **body** positions,
   distinct from public input data, destination selection, authentication headers
   or unrelated co-location. Existing stronger whole-environment BLOCK facts are
   preserved unchanged.

Validate API overloads/options and exact argument positions. Unsupported/invalid
forms retain a gap. `execFile('tool', [input])` and normal `spawn` argv forms are
required non-shell-injection neighbors; `execFile('sh', ['-c', input])` is an
explicit code-position neighbor. No claim is made that arbitrary program argv
or executable selection is universally safe. Node's official
[child_process reference](https://nodejs.org/api/child_process.html) distinguishes
shell-command APIs from direct process/argv defaults.

New facts are conditional REVIEW/INFO value relationships, not proof of successful
commands, completed transport, secret disclosure, malware or publisher trust.
Unknown platform/runtime bindings remain unknown. No severity threshold is tuned
to force a malicious corpus result or a maturity score.

## Proposed modules and integration API

- `actions-input-bindings.js`: constructs collector-owned opaque contexts from
  captured metadata/runtime identities and any supported invocation bindings;
  private WeakMap/Map records, bounded immutable profiles, no public raw authority
  constructor or serialized profile accepted by the scan entrypoints.
- `actions-input-flows.js`: analyzes those contexts with Acorn and bounded AST
  machinery, returning fixed typed facts plus counters and gap enums.
- `actions-scan.js`: creates contexts after capture and any required proof, before
  classification/Jev; adds conditional findings without clearing existing ones.
- Literal-relative import collection reuses Actions collector guards and budgets.
  Any shared IR/evaluator extraction preserves its existing callers' behavior.
- Public surface/cohort projection exposes fixed counts/enums only. Parent-owned
  package harness and CI changes stay separate from this implementation branch.

Proposed trusted interfaces are `createCollectedActionContext(capture)` and
`analyzeActionInputFlows(context)`. The former is called only by the collector
handoff; the latter rejects unknown/unregistered contexts. The capture contains
only the original selected source inventory, metadata/lifecycle records and
private invocation identity information. Exact return schemas and internal
shared-evaluator seams require parent review before major integration.

Facts cite original source/config lines, lifecycle/sink/origin enums and binding/
path/source hashes where needed. New public facts contain no raw secret values,
secret key names, input identifiers, expressions, paths, source bodies or derived
excerpts. All actual-grant, execution, requested-source acquisition and
installation-authorization limitations remain explicit. No new installation
authority is granted; generic engine BLOCK findings remain authoritative.

Jev receives only ordinary original selected source excerpts after identity
checks. No profiles, derived symbolic values, proof payloads or generated source
are added to model state. Preview/full static-report/actual authorization parity
must hold, and mocked advisory extremes must not change the static result.
No private/reserved corpus source or live Jev request is needed for development.

## Resource and isolation contract before parser integration

Keep captured import candidates in a separate collector-owned module map/role
ledger. Candidate capture never promotes generic runtime proof. Every selected
metadata/runtime/import byte must pass the actual requested Git proof before a
verified caller origin can be attached. Private registered identity records are
immutable copies; mutating/spreading the public verifier result cannot change
that authority. New analysis facts retain only original file/line citations and
fixed enums/hashes, with no derived input/key/path/expression values.

The new pass is capped at 32 action metadata profiles, 64 input declarations per
profile, 128 invocation profiles, 100 selected source files, 1 MiB per AST-parsed
file and 8 MiB selected analysis source total. Existing smaller normal collector
caps still apply; these ceilings never enlarge them. Import traversal depth is
8, with no node_modules crawl. Files above the AST cap remain acquired-but-
unmodeled gaps, including larger optional bundles.

Per analysis run, cap visited AST nodes at 200,000 (50,000 per parsed file),
abstract evaluation operations at 250,000, expression depth at 128, local call
depth at 8 and contextual local invocations at 128. At most 32 branch snapshots,
64 origins per value and 128 reported facts are retained. Unsupported/cycle/work/
report overflows retain explicit gaps rather than a complete or clean result.
Individual budget values can be lowered by trusted implementation options only;
no audited-project input can raise a ceiling.

Parsing/import discovery and source interpretation run as trusted scanner code
in a separate worker with a 256 MiB old-generation/32 MiB young-generation heap,
a shared 15-second deadline for the new analysis phase and a 1 MiB result bound.
At most two new analysis workers are admitted; the existing large-entrypoint
pool remains separately capped at two, so aggregate admission is bounded at four
workers across both pools, never unbounded. Parent cancellation/deadline paths
terminate and await the worker before releasing admission. Worker external-effect
guards remain active; only provided source strings and trusted scanner modules
are used. No target import/eval, source filesystem access or network is permitted
inside the analysis worker. Parent-side source acquisition retains canonical,
no-link/stable-read guards, the same phase deadline and caller cancellation.
Synchronous filesystem syscalls are not claimed to be preemptible. No descendant
process-containment claim is introduced.

## Implementation and assessment gates

Freeze the full declared scope before implementation, then review the binding
and evaluator APIs before integrating them. Required inert regression strata are:

- Caller literal/default vs exact event/secret origin vs unknown caller; missing
  required input; normalized input collisions; Node/composite separation.
- Local captured identity vs PR/dynamic checkout replacement; forged serialized
  profiles and unsupported remote descriptors; no requested-PR/base-snapshot
  confusion or additional target I/O.
- Aliases/destructuring, literal reassignment, branching/early return/dead code,
  branch joins, local functions/imports, shadowed or mutated process/loader/API,
  cycles and unknown callbacks/bundlers.
- Every sink role above, especially safe-argv vs explicit interpreter-code,
  literal/public data vs sensitive body, wrong API/argument/options, comments,
  strings, docs and dormant examples.
- Source/work/recursion/file/aggregate limits, cancellation/isolation, partial
  coverage, source-free public projection, original-only Jev and unchanged full
  static report/actual policy; actual packed-artifact regression checks.

Completion requires independent semantic review across the whole slice and its
remaining gap ledger. Synthetic counts or a new REVIEW result do not establish
behavior 2. Empirical 2 still needs prospectively frozen, independently adjudicated
original benign/malicious evidence across relevant independent families with
untouched evaluation and retained unavailable/error/coverage denominators.
Repeated development controls and inaccessible originals do not supply that.
Release 2 still needs the actual reviewed adapter to be published and operated
with documented supported platforms, configuration, compatibility/update/rollback
and operational evidence. Packed tests are engineering evidence, not publication.
Without publication the existing rubric still caps the achievable total at 8/10.
