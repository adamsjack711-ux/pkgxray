# Quoted-variable Shell staging source envelope

The Actions scanner now recognizes a third bounded encoded-stage form: one
single-quoted literal pathname assignment, canonical literal base64 decoding
redirected to that double-quoted parameter, and one supported interpreter naming
the same quoted parameter. Both `$name` and `${name}` spellings are supported,
including mixed spellings when the name is identical. The complete source must
match exactly those three commands plus the existing optional prefix/comments.
The finding remains medium REVIEW, alongside the unchanged two earlier forms.

The supported variable namespace is deliberately small: lowercase `stage_` or
`script_`, a nonempty ASCII alphanumeric/underscore tail and at most 64 characters
in total. This avoids treating special variables such as `RANDOM`, `SECONDS` or
`LINENO` as ordinary stored values, without claiming an exhaustive blacklist.
Arbitrary names, reassignment, declarations/export/readonly, intervening commands,
conditions, unquoted uses, mismatched names, defaults, indirection, arrays,
substitutions and appended words remain unsupported. Existing path, suffix,
source/decoded-byte, whole-file and reference-role bounds still apply. See the
[exact scope](../../docs/experimental/shell-stage-signals.md).

The recognizer reports source assignment and request syntax, **not a proven
runtime value, physical file identity or execution**. Inherited readonly/nameref
state, shell startup, traps, CWD, symlinks, races, writing and decoded-language
behavior remain unresolved. It never expands the scanner's host environment or
accesses the staged target. Tests guard environment lookup, filesystem and
process APIs while using inert sentinels. No source or decoded program executes.

New derived metadata contains no variable name or hash of that name, no pathname
value and no decoded program. Stage/path hashes and fixed mode metadata remain;
existing original-source file citations remain ordinary provenance. Public
`envelopeCounts.fileStaged` includes both staged forms. The new sibling
`quotedVariableStages` is bounded by that total; historical coverage without the
field returns `null` while preserving a valid older group. Actual inspection
records observed zeros. Missing information is never rewritten as success.

## Jev and packaged behavior

Jev preview receives only the ordinary selected **original** source, which can
contain the quoted variable and encoded literal. It receives no generated decoded
excerpt or newly inventoried source. Integration tests preserve the entire static
report and actual authorization policy, keeping REVIEW and installation holds.
No live model request ran and Jev's question, model, threshold and authority were
unchanged.

The actual packed MCP server was exercised in three separate children, with
roots restricted to Skills, literal-staged Actions and quoted-variable Actions
fixtures. Full static report/authorization parity, false installation authority,
redaction and the live operator gate passed in all three. The literal Actions
fixture reported zero quoted-variable stages; the new fixture reported one.
Raw public envelopes omitted the encoded text, decoded marker, staged filename
and binding name checked by the harness. Both Actions CLI fixtures returned
REVIEW. These are synthetic integration results, not malicious-source detections.

## Validation

Clean source `cbd86ba6013e97b4f31732248252be1a7cf95f7a`, runtime build
`fd080d463f1d54aeda1384831ecb42200448fd9b644ced1b11f6eb62c4d8301a`, passed:

- **1,603 tests**, zero failures and five existing skips (1,608 total); lint passed.
- All existing 88-case calibration, 180 correlated synthetic adversarial and
  20 formerly inspected holdout regression gates.
- Actual packed checks: 19 modules, 15 CLI cases, three isolated MCP/Jev fixture
  checks and two inert Cargo library cases.

Independent review cleared the grammar, namespace, counters, privacy, tests and
scoped docs. [Packed receipts](packed-smoke.json) and [manifest](manifest.json)
retain runtime/archive identities and log hashes. Source and packed build IDs
match. Archive SHA-256 is
`3e6a1b1f703603cf42bb5f37f080ed60d9deba159fb9d86dc20de36da0d1b199`.
The guard recorded zero denied external attempts, network, lifecycle execution,
installations, target-code execution or live Jev. Fixed trusted archive and
permission utilities were allowed for inert Cargo fixtures; the process guard
is not an OS sandbox.

## Assessment and limits

Engineering scores remain Actions **5/10**, Cargo/Rust **6/10**, and other layers
unchanged under the [existing rubric](../rust-shell-source-followup-2026-11-30/scorecard.json).
This extends source metadata within partial behavior coverage; synthetic passes
and repeated gates do not justify another score increase, accuracy estimate,
independent holdout claim or published release. Installation approval stays false.

No real-source corpus was rescanned, no missing original Cargo bytes were
acquired/substituted and no reserved outcome was used to design this grammar.
The [original-source baseline](../labelled-source-baseline-2026-11-30/README.md)
remains tied to its frozen detector. Conditional execution, unquoted or dynamic
paths, general Shell/Python semantics and physical write-to-execution identity
remain unresolved. This does not close that malicious-source gap.
