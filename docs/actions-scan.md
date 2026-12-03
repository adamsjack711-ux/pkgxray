# Experimental GitHub Actions scan

`scanGithubActions(projectPath, options)` in `src/actions-scan.js` inspects the
project's immediate `.github/workflows/*.yml` and `*.yaml` files and a supported
standalone root `action.yml`/`action.yaml` as data. It never
runs a workflow, clones an action, downloads a container, or executes package code.
Literal local `uses:` references are followed within the canonical project root.
This is an experimental local scan, not a workflow execution approval.

The first slice identifies:

- Action and reusable-workflow references using mutable tags, branches, or short
  commit references instead of full 40-character commit SHAs.
- Docker action references without a SHA-256 image digest.
- Workflow or job `permissions: write-all` declarations, explicit block-mapping
  write requests, and `id-token: write` OIDC requests.
- Same-step pull-request head checkout requests under a supported
  `pull_request_target` trigger.
- Known attacker-controlled event fields interpolated directly into `run` source.
- Run commands that pipe downloaded content straight into an interpreter.
- Language-neutral prompt-injection and concealed-text findings from the shared engine.

These checks follow GitHub's [action metadata reference](https://docs.github.com/en/actions/reference/workflows-and-actions/metadata-syntax),
[secure use guidance](https://docs.github.com/en/actions/reference/security/secure-use)
and [workflow syntax](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax).
A commit pin identifies immutable source; it does not prove that source is safe.
A mutable reference or broad permission is a REVIEW signal, not a malware claim.
Direct attacker-controlled event interpolation into run source is a BLOCK finding.
Passing the same event data through an environment variable avoids that particular
finding; safe handling still depends on the command that consumes it.

The scanner handles a bounded subset of block-mapping YAML with single-line
plain/quoted scalars and run block scalars. Flow collections, anchors, aliases,
multiline action references, complex quoted escapes, and other unsupported syntax
produce visible coverage reasons. It is not a general YAML parser. Remote actions, downloaded scripts, containers, repository settings, secret
policy, general JavaScript imports/dependencies and runtime behavior are not transitively
audited. Local reference collection is described below. Names are not checked against a trusted catalog, so this
slice makes no typosquat or publisher-identity claims.

Limits are 100 collected files shared by workflows and local targets, 256 KiB
per file, 4 MiB total source, 1,000 workflow-directory entries, 200 local
reference attempts and eight traversal levels. Callers can lower these limits. Oversized files,
invalid UTF-8, workflow names containing control characters, missing workflows, links, unreadable files, and exhausted budgets
remain visible as source gaps. The scanner refuses a symlink project root or
workflow directory. It only reads regular workflow files with no-follow and
bounded reads where supported by Node and the OS.

Every result has `allowed: false`, an incomplete source-coverage ledger, and a
mandatory authorization hold. A quiet or entirely pinned workflow remains REVIEW;
these limited checks cannot approve its execution. Source bytes and names are
returned for local integrations and should be treated as potentially sensitive.
MCP callers must apply operator-approved root enforcement and public response
redaction before exposing this API.

`sourceCoverage.complete` combines collection and semantic limitations. It is
intentionally false for every Actions scan, including a fixture whose selected
files were all read. Do not interpret it as a collection-only success rate.
Inspect `skippedFiles`, the local-reference ledger and categorized reasons for
actual omissions. `skippedFiles` counts omitted collection attempts, so repeated
main/post references to one oversized file can increment it more than once; it
is not necessarily a count of distinct unread files. The
[public-cohort diagnosis](../validation/actions-coverage-followup-2026-11-29/README.md)
records this distinction without changing the limits or original receipts.

A selected action directory can be inspected without a workflow. Exactly one
regular root `action.yml` or `action.yaml` is admitted under the same source and
reference budgets; ambiguous pairs, linked metadata or unsafe reads remain gaps.
A collected root appears as `kind: "action-root"` in the reference ledger.
Missing-workflow reasons are suppressed when that standalone metadata is read,
while unsupported runtime semantics keep the mandatory hold.

## Local action and reusable-workflow sources

A workflow's literal `uses: ./path` can collect one `action.yml` or `action.yaml`
from that directory; ambiguous pairs are omitted. Job-level reusable workflow
references must name a file directly under `.github/workflows`. Local `uses`
inside composite action steps remain workspace-relative, matching workflow
checkout semantics. Fields named `uses` inside environment or input mappings
and text inside `run` block scalars cannot create file-read requests.
Executable steps require the exact workflow `jobs/<job>/steps` or composite
action `runs/steps` context. Nested data fields named `steps`, fake workflow
jobs in action metadata, and Node-action `steps` do not create execution edges.
Metadata roles come from initial workflow discovery, explicit standalone root
admission or resolved local-action references. A workflow named `action.yml`
does not gain action authority from its basename; dual-role requests stay
unresolved. The collected `workflowFiles`/`actionFiles` ledgers preserve these
roles separately from Node `runtimeFiles`.

The declared-input extension connects supported action metadata, caller origins,
bounded lexical JavaScript value flow and four conditional sink roles: shell
command, executable path, explicit interpreter code argument and secret-context
outbound request body. It supports a bounded literal relative CJS/ESM import
subset with captured module-format context, not package/dependency loading.
Caller linkage requires the exact privately verified selected-action context;
ordinary local scans do not acquire revision authority. A separate SDK-only
`expectedActionGitRevision`/`actionGitObjectProof` pair verifies selected action
metadata, runtime/import and configuration bytes independently of the caller
workflow snapshot. The existing all-source proof pair remains separate.
Unsupported syntax, contexts, ambiguous loader behavior and exhausted bounds
remain explicit gaps; original selected text alone reaches Jev. Read the
[declared scope, proof ordering and interpreter limitations](experimental/actions-input-flow-design.md)
before consuming these medium, conditional REVIEW facts. They do not establish
actual input values, path feasibility for arbitrary JavaScript, execution,
network delivery or malicious intent, and never authorize installation.

For JavaScript actions with a recognized `runs.using`, literal `main`, `pre` and
`post` `.js`/`.cjs`/`.mjs` candidates are read relative to the action directory.
They receive the shared JavaScript behavioral checks in addition to neutral text
checks. The existing calibration still applies, including build-output finding
downgrades; collecting an entrypoint does not establish complete JavaScript
execution coverage or make these findings a comprehensive malware detector.
Composite `run` steps and nested references use the same conservative YAML view.
Docker actions can collect a literal `Dockerfile` (including names such as
`build.Dockerfile`) as text, but no image, build context or referenced COPY/RUN
file is fetched or executed. Unsupported runtime declarations remain explicit gaps.

Composite Bash/sh steps additionally collect a narrow class of literal bundled
script targets anchored to the captured action directory. Supported anchors are
`$GITHUB_ACTION_PATH`, `${GITHUB_ACTION_PATH}` and `${{ github.action_path }}`;
the scanner maps these names to captured source, never its own environment.
GitHub documents the composite-only action path in its
[default-variable reference](https://docs.github.com/en/actions/reference/workflows-and-actions/variables#default-environment-variables).
The command must put the anchored path in executable position, or pass it as the
script argument to a supported literal Bash/sh, Python or Node interpreter.
Interpreter options/inline code remain unresolved except a literal `--` separator.
An exact standalone `set -e`, `set -u`, `set -eu` or `set -ue` may precede the
supported commands. Other flags, positional-parameter assignments, operators or
unknown calls remain unresolved; no shell state is evaluated or executed.

The initial grammar supports direct `.sh`/`.bash`/`.py`/`.rb` targets and matching
explicit Shell, Python and Node suffixes; Node scripts use `.js`/`.cjs`/`.mjs`.
Unsupported suffix/interpreter pairs, custom Node suffixes and PowerShell/custom
outer shells remain hashed unresolved references. Shell/Python/Ruby sources
remain language-neutral or unsupported-language text; only explicit Node
declarations/invocations populate the collector's JavaScript runtime list.
A JS-looking suffix under Bash does not promote a script to Node analysis.

Only the supported Bash/sh run grammar is inspected. Comments do not create
references; echo/string examples, assignments, unknown commands, substitutions,
escaping, operators, other expression contexts, unsafe/parent paths and ambiguous
YAML abstain. The captured action directory and target suffix use a conservative
ASCII path subset; spaces or quoting characters in that directory stay unresolved.
Folded `run` scalars stay unresolved; ordinary scalar commands and
literal `|` blocks use the bounded command grammar. Dynamic environment mappings,
changed action-path bindings or
startup/PATH overrides also remain unresolved. GitHub expression replacement is
recognized before shell quoting; single-quoted ordinary environment variables
are treated as literal text. Unknown GitHub contexts are rejected before shell
comments are removed, because GitHub expands those contexts before parsing the
script. At most 32 simple command lines, 64 words per line
and 8,192 characters are considered. The helper does no shell parsing beyond
this subset and never invokes an interpreter, command or target code.

A separate source-discovery subset recognizes a composite action's first step
when its sole Bash/sh command is `echo "$ACTION_DIRECTORY" >> "$GITHUB_PATH"`
and its sole step environment entry binds `ACTION_DIRECTORY` exactly to
`${{ github.action_path }}`. Aliases must use the bounded custom namespace
`ACTION_[A-Z][A-Z0-9_]{0,63}`; Bash magic/control names such as `RANDOM`, `LINENO`
and `BASH_ENV` cannot establish this binding through an environment declaration.
Braced variable spellings and an unquoted `$GITHUB_PATH` target are accepted.
Declaration order does not matter. The immediately following Bash/sh step may
name one bare literal `.sh` command with optional simple literal arguments.
Only that action-relative file becomes a conditional source candidate, sharing
the same guarded collector. The alias itself is step-local. No PATH state is
carried between actions or workflows, or past an intervening step.

This subset abstains on earlier opaque steps, duplicate mapping containers,
dynamic or additional environment entries, `GITHUB_PATH`/PATH/startup overrides,
conditions, extra commands, trailing shell comments, functions, assignments,
concatenation, unsupported shells and shell expansion. The reference ledger marks
the candidate `conditional-next-step-action-path`; coverage reasons state that
PATH availability, command selection, step success and execution are unverified.
This is a may-reference under ordinary runner/builtin semantics, not a runtime
edge, proof of successful PATH modification or unique executable resolution.
Shell startup overrides and runtime writes remain unknown. JavaScript runtime
provenance, incomplete-source holds and installation authority are unchanged;
Jev can receive only the original captured text under its existing selection rules.

A weaker, separate route captures **possible source context** in a composite
sequence of at most 32 steps. An exact alias/append seed may occur at any step
and may have a trailing literal shell comment. Its own metadata must have one
Bash/sh run, one shell and exactly one environment binding. In this route only,
the predefined `GITHUB_ACTION_PATH` is also accepted as an alias when its explicit
step environment value is exactly `${{ github.action_path }}`. Other platform
variables and shell magic/control variables remain unsupported. A candidate
consumer must occur strictly after a valid seed and have its own unique Bash/sh
run containing the sole bare literal `.sh` command. No same-step or future-seed
lookup is performed; multiple seeds only repeat a syntactic association with the
same action directory, not an inferred PATH order.

Other steps may use external actions, environment mappings, conditions, functions,
multiple commands or other opaque metadata. The consumer's additional metadata
is also opaque, including environment overrides and conditions; its own run/shell
must still be unambiguous and cannot coexist with `uses`. These fields do not
establish command bindings, branch outcomes or execution. Duplicate mapping
keys/containers and unsupported YAML syntax abstain; nested env or metadata keys
named run/shell cannot supply executable fields. Seed environment overrides or
dynamic bindings remain unsupported, and unknown expressions in the append are
rejected before comment stripping. Shell, PATH, environment and filesystem
effects remain unresolved throughout; captured bytes are the current local source
snapshot, not verified bytes that would be present or execute at runtime.

This route records `composite-context-script` with
`sourceDiscovery=possible-action-path-context`, setup/consumer lines and
`interveningEffectsUnresolved=true`. It retains only a syntactic action-directory
association; it does not carry or resolve runtime PATH state, establish a
consumer-to-file execution edge or prove executable availability. Context-only
files receive language-neutral text checks and original-text Jev selection,
with an unsupported-behavior hold. They are excluded from JavaScript runtime
provenance, typed input flows and shell-stage decoding/signals. If an independent
supported explicit reference also collects the same file, its existing analysis
role is preserved regardless of collection order. Findings in captured source
text may affect the verdict; collection still grants no installation authority.

Collected composite source shares the unchanged 256-KiB/file, 100-file and
4-MiB limits. It does not inherit the opt-in large Node main/pre/post allowance.
Sensitive composite script paths, links/hard links, binary text and changed
reads remain gaps. Unresolved composite references expose a fixed reason and
`referenceSha256` rather than raw command text; omitted resolved targets retain
only their hash. Imports, child processes, conditional execution and runtime
file mutations remain unmodeled, so collection does not authorize execution or
establish complete language behavior. Optional Jev sampling retains its existing
source exclusions, bounds and static-verdict isolation.

All target paths remain inside the canonical project root. Parent traversal,
absolute paths, other expression/expansion paths, links, special files, non-UTF-8 or
binary text, oversized files and unstable reads are omitted with coverage reasons.
No arbitrary directory tree is walked: only supported literal targets are read.
The source budgets are shared with workflow collection; exhausted budgets and
cycles remain visible. Repeated targets are read once. The `localReferences`
coverage ledger records source file/line, resolved target when collected, kind
and collected/omitted/cycle status. Raw declaration text is omitted; uncollected
target paths are represented by SHA-256 identities. This is an evidence
ledger, not an execution graph or a declaration that every possible reference
was resolved. Quiet, fully collected local actions still require REVIEW.

Collected local source participates in the same Jev excerpt selector as root
workflow text. Live review is still explicit, bounded, secret-filtered and
advisory; static BLOCK and coverage holds are not changed by Jev results.


## Permission and privileged-checkout signals

Explicit `write` fields under workflow or job `permissions` produce cited
`actions-write-permission` REVIEW findings. `id-token: write` instead produces
`actions-oidc-permission`: it allows OIDC token requests, not repository writes.
Legitimate publishing/deployment jobs can need these grants. The scanner asks
for a least-privilege review and does not infer effective permissions from
repository defaults, fork restrictions or job overrides. Read/none grants do
not produce write findings. Unknown permission names/values remain coverage gaps.

A supported scalar or block trigger for `pull_request_target`, combined with an
`actions/checkout` step's literal `${{ github.event.pull_request.head.sha }}`,
`.head.ref` or `${{ github.head_ref }}` input, produces
`actions-privileged-pr-checkout`. Correlation stays within one sequence step in
one job; env/input keys, comments, run strings and other steps cannot supply it.
This is REVIEW, including for a legitimate workflow, and does not claim that
checkout or later code executed. Conditions, checkout protections and secrets
remain unresolved. Complex event syntax/expressions outside this subset are
not correlated.

These signals follow GitHub's [permission semantics](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#permissions)
and [untrusted checkout guidance](https://docs.github.com/en/actions/reference/security/secure-use#mitigating-the-risks-of-untrusted-code-checkout).
They preserve existing BLOCK evidence, mandatory holds and Jev's advisory role.

## Optional large JavaScript entrypoint inspection

The default 256-KiB source-file limit remains unchanged. A trusted caller may
request a separate experimental scope for larger literal Node `main`, `pre` and
`post` entrypoints:

```js
const result = await scanGithubActions(projectPath, {
  inspectLargeEntrypoints: true,
  largeEntrypointOptions: { timeoutMs: 10000 } // optional; hard limits only lower
});
```

The separate budget allows at most four MiB per file, eight MiB total and eight
distinct large entrypoints. `largeEntrypointOptions` may lower `maxFileBytes`,
`maxTotalBytes`, `maxFiles` and `timeoutMs`; no hard maximum can be increased.
This does not enlarge ordinary workflow, Dockerfile or small-entrypoint budgets.
Only a supported literal Node JavaScript path above the normal per-file limit is
eligible. Symlinks, hard-linked large files, path escapes, special files, binary
and malformed UTF-8 input remain omitted. Stable reads bind complete acquired
bytes to SHA-256; repeated main/post references share one acquired source.

Large text is excluded from the main-thread audit and sent to a trusted offline
worker with 256-MiB old-heap and 32-MiB young-heap bounds, a 15-second default and
maximum analysis deadline, a one-MiB result bound and two-worker admission limit.
The worker never imports, evaluates or executes the inspected source. Existing
network/process guards apply. Deadline/cancellation paths terminate the worker
before releasing admission. These are application/JavaScript-heap controls,
not an OS sandbox, total RSS bound or hard deadline for filesystem acquisition.

`sourceCoverage.largeEntrypoints` separates staged and inspected files/bytes,
status, limits and full-file SHA-256 identities. A completed worker means the
existing bounded heuristics ran over those full supplied bytes, **not** that
JavaScript semantics were fully analyzed. The engine's existing one-MiB
flow/execution-graph limits and other bounded passes remain; their gaps remain
in the findings. Runtime imports, execution and dependency semantics are still
unresolved, and the combined coverage flag remains false.

A failed, busy or timed-out worker retains explicit omissions and does not
return its staged source as inspected. Existing YAML/other-source BLOCK findings
survive failure. Successful large-source findings merge into the static report;
BLOCK remains BLOCK and a quiet result remains REVIEW. Successfully inspected
large text reaches the existing Jev selector only when preview/live is explicitly
requested, with the usual excerpt budgets and secret exclusions. Neither Jev
probabilities nor worker success authorize installation.

```sh
node --test test/actions-large-entrypoints.test.js test/actions-scan.test.js
```

The opt-in scope must be recorded separately from the earlier public Actions
baseline. Reading previously oversized bytes is broader supported collection,
not a claim of improved malware recall or evidence that the original holds were
false positives. No target build, package installation or execution is involved.

## Jev advisory review

Use `options.jevReview: "preview"` for the existing no-network excerpt preview,
or `"live"` for explicit hosted classification through the existing Jev adapter.
Credentials and the model remain controlled by the adapter; no target file can
configure them. `jevOptions` is an internal trusted-caller/testing seam and must
not be forwarded from an MCP tool argument.

Selected workflow text and filenames can leave the machine in live mode. The
existing bounded selector and sensitive-material exclusions apply. Jev only
classifies prompt-injection attempts in sampled text. It does not evaluate YAML
semantics, runtime safety, or publisher trust. Jev probabilities, failures, and
unavailability never change the static verdict or clear a mandatory hold. MCP
integrations must retain the existing operator opt-in and redact excerpt content
using `publicJevReview`.

Validation: `node --test test/actions-scan.test.js`. The tests use synthetic local
workflows and mocked API replies, including extreme Jev probabilities. No live
source upload or accuracy claim is part of these tests.
