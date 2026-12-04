# Literal file-staged Shell source envelope

The Actions scanner now recognizes a second bounded encoded-stage form: a
canonical quoted base64 literal is decoded with one plain `>` redirect to a
single-quoted pathname, followed by one supported interpreter command naming
exactly the same quoted pathname. Both forms remain medium-severity REVIEW
findings. The previous direct pipeline form remains supported.

The complete source must match the tiny supported grammar. Unknown commands,
variables, conditions, extra arguments, interpreter options, `sudo`, append,
forced-clobber or fd redirects, mismatched spelling/suffixes, unsupported path
components and budget overflow abstain. The
[implementation scope](../../docs/experimental/shell-stage-signals.md) describes
all path, byte, reference and interpretation bounds.

This establishes a requested write and later interpreter operand with matching
literal spelling. It does **not** establish the identity of an actual file,
successful writing, symlink/CWD/race behavior, execution, decoded program behavior
or malicious intent. The recognizer never stats, reads, creates or otherwise
accesses the staged pathname. An inert symlink fixture with denied filesystem and
process APIs verifies that boundary. Ordinary encoded installers can match;
encoding alone still does not justify BLOCK or installation approval.

New stage fields contain only byte counts, stage/interpreter kind and SHA-256
hashes. They contain no decoded code or literal staged pathname; the existing
source-file citation remains. Fixed public `envelopeCounts` distinguish pipeline and
file-staged forms, with missing, poisoned and inconsistent historical groups
remaining unknown (`null`). These are partial coverage counters, not a complete
behavior claim.

## Jev and public MCP behavior

Jev preview receives only its ordinary selected **original** synthetic source.
That original source can include the encoded literal and its quoted filename;
no decoded source is generated, inventoried or forwarded. The integration test
compares the whole static report and actual authorization-policy result with and
without preview, retaining REVIEW and installation holds. No live request ran.

The actual packed MCP server was checked separately for Skills and Actions,
each restricted to its own synthetic fixture root. Both preserved full static
reports and authorization during preview and rejected live mode through the
existing operator gate. The Actions result recognized one file-staged form and
zero direct pipelines. Encoded text, decoded marker and the literal staged path
were absent from the raw public MCP envelopes. This strengthens the earlier
verdict-only package assertion without changing runtime policy or Jev's role.

## Validation

The clean candidate source `3f2af7b5197d5c7ae794091dae3b2affd0b80272`, runtime
build `0727a6f68ac812ab21f6ef750bb8fcedcedce058cfec25ef82336c652de404c0`, passed:

- **1,596 tests**, zero failures and five existing skips (1,601 total); lint passed.
- All gates in the existing 88-case calibration benchmark, 180 correlated
  synthetic adversarial cases and 20 formerly inspected holdout cases.
- Packed runtime checks for 19 modules, 14 CLI cases, separate Skills/Actions
  MCP/Jev boundaries and two inert Cargo library cases.

Independent review cleared the code, tests, path/projection bounds and scoped
documentation. [Packed receipts](packed-smoke.json) and [manifest](manifest.json)
retain build identities, results and log hashes. Source and packed build IDs
match. The archive SHA-256 is
`65e2c304c0f4522a45f9dca8ab5fa746502dcb7a54803a954157699c01dae262`.
The package guard recorded zero denied external attempts, network, target code,
lifecycle execution, installations or live Jev. Only fixed trusted archive and
permission utilities were allowed for the inert Cargo library fixtures; this is
a process guard, not an OS sandbox.

## Assessment and remaining scope

Scores remain unchanged from the
[existing engineering assessment](../rust-shell-source-followup-2026-11-30/scorecard.json):
Actions **5/10**, Cargo/Rust **6/10** and all other layers unchanged. A second
literal metadata form stays within partial behavior coverage; synthetic passes
and repeated package gates do not establish detection accuracy or new empirical
maturity. Expanded layers remain unpublished and installation authority is false.

The earlier [frozen original-source baseline](../labelled-source-baseline-2026-11-30/README.md)
remains tied to its original detector. No real source was rescanned under this
candidate, no missing Cargo original was substituted/acquired, and no reserved
outcome informed this extension. Conditional execution, variable or unquoted
staged paths, decoded-language semantics and physical write-to-execution identity
remain unresolved. This adds a supported literal form; it does not close the
previously recorded Shell/Python malicious-source gap.
