# Literal encoded stages in collected Actions shell

The experimental Actions scanner reports a medium REVIEW finding for three
complete source envelopes in explicitly collected composite shell references:

- `printf` with a single-quoted `%s` format and canonical base64 literal, piped
  through `base64 --decode` or `base64 -d` to bare `sh`, `bash` or `python3`.
  This existing form has `envelopeKind: pipeline`.
- The same literal `printf`/decoder pipeline followed by one `>` redirection to
  a single-quoted literal pathname, then exactly one command naming that
  **byte-identical quoted pathname** as the sole operand of bare `sh`, `bash`
  or `python3`. This form has `envelopeKind: file-staged-literal-path`.
- Exactly one standalone `NAME='supported literal pathname'` assignment, then
  the canonical literal `printf`/decoder pipeline with one `>` to `"$NAME"` or
  `"${NAME}"`, then a bare supported interpreter with the same double-quoted
  parameter name as its sole operand. The two expansion spellings may differ;
  the binding name must match exactly. This form has
  `envelopeKind: file-staged-quoted-variable`.

Only blank lines, comments, a supported shell shebang and one initial `set -e`,
`set -u` or combined option are otherwise allowed. Direct references to the
outer shell source also require the supported shell shebang. Conflicting
interpreter roles abstain. No target instruction is executed.

The assignment namespace is deliberately positive: a case-sensitive lowercase
`stage_` or `script_` prefix followed by a nonempty ASCII letter/digit/underscore
tail, with at most 64 characters overall. Arbitrary names, uppercase aliases,
leading underscores, special/positional shell parameters and shell/runtime names
such as `PATH`, `IFS`, `RANDOM`, `SECONDS`, `LINENO`, `PIPESTATUS`, `GROUPS`, `UID`
or `BASH_ENV` are outside that namespace. This is not a claim that a special-name
blacklist is exhaustive. Only one ordinary assignment with no spaces around `=`
is admitted; `export`, `readonly`, `local`, declarations, append assignments,
reassignment and intervening commands are unsupported. Defaults, indirection,
length/array/arithmetic expansion, suffix removal and substitutions abstain.
The helper never looks up or expands the host process environment.

The staged pathname has at most 1,024 ASCII characters and 32 components, with
one optional leading slash. Components start with an ASCII letter or digit and
contain only letters, digits, period, underscore or hyphen. Empty, repeated,
dot/parent, hidden, leading-dash, trailing-period and reserved device components
are excluded, as are common credential/key/secret/password/token stems.
`sh`/`bash` require a `.sh` or `.bash` suffix; `python3` requires `.py`.
No spelling normalization, aliases, other variable forms, substitutions, globbing,
spaces, escaped quotes, interpreter flags, `sudo`, absolute interpreter commands,
`>>`, `>|` or fd redirects or additional commands are resolved. Double quotes
are supported only for the exact parameter operands in the three-command form;
they cannot quote a literal pathname, add a prefix/suffix or concatenate words.

This is an encoded-source envelope, not a malicious behavior finding. The
canonical literal is decoded as bounded UTF-8 data and reported by byte count,
SHA-256, interpreter and envelope kind only. Both staged forms additionally
report only the assigned/literal pathname's SHA-256. No source variable name or
name hash is added to derived metadata. It never returns the pathname value or
decoded program as derived match/finding metadata. Existing original-source file names
remain ordinary provenance. No decoded source is recursively scanned, executed,
added to source inventory or sent to Jev. A requested Jev review sees only its
ordinary selected **original** source, which can naturally contain the encoded
literal and quoted pathname; it never receives a generated decoded excerpt.

The two-command form establishes only a lexical same-path request. The
three-command form additionally recognizes a source assignment and two requests
naming that same quoted parameter, without certifying a runtime value or binding.
The scanner never stats, opens, reads, writes, follows links at, or otherwise
accesses the
staged pathname. It does not establish physical file identity, working directory,
symlink/alias resolution, races, overwriting of the source itself, successful
writing, later execution or a relationship to existing filesystem bytes.
Inherited readonly variables, shell startup state, traps and other runtime
effects remain unverified even for a supported prefixed variable name. These
limitations apply to both relative and absolute literal paths. The path syntax
policy is a conservative admission subset, not filesystem containment or
complete credential-path detection.

The source must fit the full-file limit; no accepted prefix earns this finding.
The pass admits at most 200 reference entries and reads at most 100 files,
128 KiB per file and 2 MiB total. Each decoded stage is at most 64 KiB.
Reference-ledger overflow abstains for the whole pass so later conflicting roles
cannot disappear behind an admission prefix. Invalid UTF-8, NUL, noncanonical
encoding, unknown binding/control syntax and unsupported staging forms abstain.
Only collector-resolved composite shell candidates are considered, not arbitrary
shell files, docs/examples/tests, workflow inline scalars or remote bytes.

Public coverage retains fixed counters and `envelopeCounts: {pipeline,
fileStaged}`. Envelope counts are exposed only when bounded and consistent with
the total matched/file counts. Missing, poisoned or inconsistent groups are reported as
unknown (`null`), including historical coverage without those fields; actual
inspection emits its observed zeros. `fileStaged` includes both staged forms.
A sibling `quotedVariableStages` reports only the three-command subset, bounded
by `fileStaged` and the existing file limit. Historical coverage without that
field or poisoned/inconsistent values yields `null` for this new count while
preserving a valid older envelope group. Actual inspection emits observed zeros.
Neither decoded data, path values nor variable names enter this projection, and
`decodedBehaviorModeled` remains false.

Command bindings, inherited shell configuration, pipeline success, decoded
language semantics, reachability, execution and malicious intent remain
unverified. Ordinary encoded installers can match and still require human
assessment; encoding alone does not justify BLOCK. Existing BLOCK findings and
source/authorization holds remain. This does not close the previously recorded
conditional/unquoted file-staged Shell/Python behavior gap, justify a
recall estimate, or change an engineering score.

Tests use inert synthetic stages as data, including an ordinary encoded
no-operation program, quoted examples, decoder-only redirection, spelling and
suffix mismatches, alternate redirections, aliases/control flow, whole-file and
aggregate bounds, conflicting roles, collector omission, public redaction and
Jev preview. Quoted-variable tests also reject special/unsupported names,
mutation and parameter-expansion neighbors, and guard host environment lookup.
A symlink fixture plus denied filesystem/process APIs confirms that target-path
contents are not accessed. No test executes a decoded stage or sends
a live model request.
