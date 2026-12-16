# Conditional workflow secret request templates

This unpublished increment adds `src/actions-workflow-secret-flows.js`, an
independent, data-only reader of captured consumer workflow text. The existing
`pull_request_target` checkout/execution graph retains its original meaning and
event guard. This increment makes no score, maturity, publication or unseen
accuracy claim. Development uses inert regressions; private original workflows,
labels, terminal results and historical evaluation evidence are not inputs.

The reader connects named `secrets.NAME` expression references to declared curl
body/header operand **templates** through supported workflow/job/step environment
mappings and same-step assignments/aliases. It reports medium
`actions-secret-context-request-template` findings. These facts require REVIEW;
they never authorize installation or supersede other engine findings or BLOCKs.

Actions expression substitution happens before shell parsing. Unknown secret
bytes can change shell syntax, word boundaries, curl option interpretation or
file syntax. A direct expression is therefore an opaque template reference,
never a resolved value or fixed runtime argument. Shell environment expansions
are tracked separately by their shell quoting rules: single-quoted and escaped
parameters are literal, and unquoted dynamic request arguments abstain. Even
quoted environment expansion does not establish which bytes curl would send.
Facts concern template source linkage under ordinary shell and command bindings,
not actual secret availability, grants, event/condition outcomes, runtime state,
request success, execution, transmission, exfiltration or maliciousness.

The supported declaration subset uses the existing bounded block YAML parser:
scalar environment values, normal POSIX runner labels, and scalar or literal `|`
run blocks. Environment names override matching names from workflow to job to
step; same-step assignments replace prior bindings. Supported shell lines are
standalone literal/parameter assignments (optionally `export`), one-name `unset`
(which clears modeled provenance), comments, and strict curl commands. Aliases
are variable assignments, not shell `alias` commands. Each run starts with a new
binding map; no shell state or staged files carry between steps or jobs. The
reader models declared environment configuration, not mutations by prior steps,
actions or GITHUB_ENV. Those runtime bindings remain unverified.

Curl supports separate `-d`, `--data`, `--data-raw`, `--data-binary`,
`--data-urlencode`, `-H`, `--header` operands, literal HTTP(S) destinations, optional
literal method flags, and a small allowlist of silent/failure flags. Header
templates require a literal colon. File operands beginning with literal `@`,
urlencode file/name syntax, dynamic destinations, unknown flags, attached option
forms, redirects and additional commands abstain. A reference in a URL, comment,
literal parameter spelling or unrelated assignment cannot create a body/header
fact. Direct expressions inside shell single quotes still substitute in Actions.

Declared command-search, interpreter startup or curl configuration bindings
(including PATH, IFS, BASH_ENV, ENV, HOME and CURL_HOME), and reserved shell
variables (including RANDOM, SECONDS, LINENO and BASH_*), abstain, including
assignment/unset forms. Declared YAML environment mappings with `GITHUB_*` or
`RUNNER_*` names also abstain at workflow, job and step scope. GitHub default
variables cannot be overwritten by those declarations; the prefix guard is a
conservative extension of the documented default-variable restriction in the
[Actions variables reference](https://docs.github.com/en/actions/reference/workflows-and-actions/variables).
A standalone assignment to such a name inside a supported shell run remains a
local shell binding and can retain ordinary provenance; it is not modeled as an
ignored Actions environment declaration. Inherited machine state is never resolved.

Unknown transformations, unset forms, functions, shell aliases, substitutions,
heredocs, pipelines, compounds, loops, shell conditionals, globs, line
continuations and unknown commands reject the entire run step, including earlier
candidate links. Unsupported shell/defaults, containers, matrices, reusable jobs,
unknown declaration contexts and unsupported environment expressions retain
explicit gaps. Workflow/job/step `if` conditions and declared events are unresolved
configuration context; the reader does not simulate them. Arbitrary Bash, full
Actions/YAML execution and file-staged credential flows are outside scope.

Facts cite original workflow/source/request lines, fixed body/header enums and a
SHA-256 of the secret name. They contain no secret values, raw names, destinations,
generated shell source or derived payloads. `sourceCoverage.workflowSecretFlows`
exposes fixed counters/gap enums and false availability/conditions/execution
flags, including `runtimeBindingsVerified: false`. Only `publicSurfaceResult`,
local MCP and cohort projections drop unknown metadata and captured source. Raw
SDK `scanLocalSurface` results and CLI `--format json` output include captured
original source and must stay private. Jev receives only
selected original workflow excerpts. Keyless preview and mocked success/failure
responses preserve the entire static report and fresh authorization policy.

Limits are 100 files, 256 KiB per file, 4 MiB total, 64 jobs, 256 steps and
2000 YAML nodes with mapping depth 32 per file, 16 KiB run text/expanded word,
4096 words, 200000 reader operations, 256 provenance sources/facts and a one
second cooperative deadline per pass. Provenance and expanded strings are capped
before copying, including repeated alias expansion. Parser failure, internal
error and all budget failures produce explicit gaps. Step syntax failure discards
that whole step; file-level budget failure discards that whole file. Earlier
independent files/steps may retain facts with explicit incomplete coverage.
This synchronous bounded reader adds no workers, dependencies, subprocesses,
network calls, source requests or installations. Existing SDK worker isolation
and outer resource limits continue to apply where that SDK path uses them.
