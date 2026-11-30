# Literal encoded stages in collected Actions shell

The experimental Actions scanner reports a medium REVIEW finding for two
complete source envelopes in explicitly collected composite shell references:

- `printf` with a single-quoted `%s` format and canonical base64 literal, piped
  through `base64 --decode` or `base64 -d` to bare `sh`, `bash` or `python3`.
  This existing form has `envelopeKind: pipeline`.
- The same literal `printf`/decoder pipeline followed by one `>` redirection to
  a single-quoted literal pathname, then exactly one command naming that
  **byte-identical quoted pathname** as the sole operand of bare `sh`, `bash`
  or `python3`. This form has `envelopeKind: file-staged-literal-path`.

Only blank lines, comments, a supported shell shebang and one initial `set -e`,
`set -u` or combined option are otherwise allowed. Direct references to the
outer shell source also require the supported shell shebang. Conflicting
interpreter roles abstain. No target instruction is executed.

The staged pathname has at most 1,024 ASCII characters and 32 components, with
one optional leading slash. Components start with an ASCII letter or digit and
contain only letters, digits, period, underscore or hyphen. Empty, repeated,
dot/parent, hidden, leading-dash, trailing-period and reserved device components
are excluded, as are common credential/key/secret/password/token stems.
`sh`/`bash` require a `.sh` or `.bash` suffix; `python3` requires `.py`.
No spelling normalization, aliases, variables, substitutions, globbing, spaces,
escaped/double quotes, interpreter flags, `sudo`, absolute interpreter commands,
`>>`, `>|` or fd redirects or additional commands are resolved.

This is an encoded-source envelope, not a malicious behavior finding. The
canonical literal is decoded as bounded UTF-8 data and reported by byte count,
SHA-256, interpreter and envelope kind only. The staged form additionally reports
only the pathname's SHA-256. It never returns the pathname value or decoded
program as derived match/finding metadata. Existing original-source file names
remain ordinary provenance. No decoded source is recursively scanned, executed,
added to source inventory or sent to Jev. A requested Jev review sees only its
ordinary selected **original** source, which can naturally contain the encoded
literal and quoted pathname; it never receives a generated decoded excerpt.

The two-command form establishes only a lexical same-path request. The scanner
never stats, opens, reads, writes, follows links at, or otherwise accesses the
staged pathname. It does not establish physical file identity, working directory,
symlink/alias resolution, races, overwriting of the source itself, successful
writing, later execution or a relationship to existing filesystem bytes. These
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
fileStaged}`. Envelope counts are exposed only when bounded and consistent with the total
matched/file counts. Missing, poisoned or inconsistent groups are reported as
unknown (`null`), including historical coverage without those fields; actual
inspection emits its observed zeros. Neither decoded data nor path values enter
this projection, and `decodedBehaviorModeled` remains false.

Command bindings, inherited shell configuration, pipeline success, decoded
language semantics, reachability, execution and malicious intent remain
unverified. Ordinary encoded installers can match and still require human
assessment; encoding alone does not justify BLOCK. Existing BLOCK findings and
source/authorization holds remain. This does not close the previously recorded
conditional, variable/unquoted file-staged Shell/Python behavior gap, justify a
recall estimate, or change an engineering score.

Tests use inert synthetic stages as data, including an ordinary encoded
no-operation program, quoted examples, decoder-only redirection, spelling and
suffix mismatches, alternate redirections, aliases/control flow, whole-file and
aggregate bounds, conflicting roles, collector omission, public redaction and
Jev preview. A symlink fixture plus denied filesystem/process APIs confirms that
target-path contents are not accessed. No test executes a decoded stage or sends
a live model request.
