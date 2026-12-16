# Opt-in large physical Actions input flows

`inspectLargeInputFlows:true` opts the Actions SDK into bounded typed analysis of
fully captured original supported Node20/Node24 main/pre/post files up to 4 MiB each, eight large
physical roots and 8 MiB aggregate large-root bytes. The CLI spelling is
`--inspect-large-input-flows`; the surface MCP parameter is
`inspectLargeInputFlows` (boolean, default false, Actions only). The pinned root
Action artifact SDK accepts the same boolean under its existing archive/proof and
preview-only model rules. No new provider, URL, proof JSON tool route or callback
is exposed.

This flag enables the needed large physical-root acquisition independently of
`inspectLargeEntrypoints`. That existing flag still requests its own generic
large-source heuristic worker. Neither flag silently opts into the other model;
they may be combined. Without the new flag the typed per-file ceiling stays
1 MiB. This is not webpack, ncc or other bundler-loader support. Files can parse
successfully while their custom loaders, chunks, eval/bootstrap mutation,
callbacks or other unsupported semantics remain explicit gaps.

## Original source and format authority

Only actual collector-selected, fully captured original physical Node roots can
receive the larger typed allowance. The private opaque context freezes that root
list; caller-supplied coverage, module profiles or serialized context claims
cannot nominate files. Ordinary imports retain their existing 256 KiB acquisition
and 1 MiB AST ceilings. No module bodies are extracted into synthetic carriers,
no wrappers are synthesized, and no generated/derived source goes to Jev.

In this mode nearest-package context is collected before large-root discovery,
in deterministic root-path order. Explicit `.cjs`/`.mjs` formats need no package
inference. `.js` format uses the existing verified within-root package boundary;
absent-type syntax detection still requires its supported AST subset. No external
parent package is read or assumed. Unprovided Git subtrees are unresolved, never
absence evidence. Every requested independent all-source/runtime proof checks
newly captured config/import bytes before interpretation, and final context
verification precedes classification, flow workers and Jev. No workflow,
repository or publisher authentication is added.

The large-root ledger charges staged originals once. Small config/import reads
use the existing normal 4 MiB allowance, with 256 KiB per-file and shared file
ceilings. Acquisition remains bounded by the existing normal-plus-large ledgers;
this does not make all independent maxima jointly analyzable. Existing tighter
8 MiB selected-source proof/context and parsed-source ceilings, 16 MiB IPC and
other bounds still apply. Exhaustion is a categorical requested-proof failure or
explicit partial-analysis gap; source/proof scope is never silently dropped.

## Bounded analysis and reporting

Discovery and interpretation keep the existing shared 200,000 AST nodes,
50,000 nodes per file, 250,000 abstract operations, 32 branch snapshots, 128 local
calls/facts and other typed-model ceilings. Workers remain 256/32 MiB old/young
heap, at most two typed/discovery workers, a shared 15-second phase deadline and
1 MiB result cap. Cancellation/deadline terminates and awaits workers before
releasing admission. These are scanner-worker limits, not an OS-wide sandbox or
preemption guarantee for filesystem calls.

Coverage now separates `parseNotAttempted` format/size/budget/source reasons and
actual `syntaxErrors`. Discovery has its own size/budget and syntax-error fields.
`parse-subset` no longer gets added merely because another admission gate returned
no AST. `filesParsed` and large `parsedFiles` mean Acorn was attempted, including
syntax/node-budget failures; they do not assert complete behavioral coverage.
The large counters count unique physical roots; ordinary parser-work counters
retain their existing attempt accounting.

`capturedImportFiles`/`capturedImportBytes` count unique module/config membership,
not new filesystem reads. That membership is partitioned into `normalRead*`
(successful newly captured config/import reads), `cachedNormalModule*` (already captured normal files)
and `cachedLargeModule*` (already staged large physical roots). File and byte
counters are separate for each group. Reusing a large pre/post file as a module
adds membership but performs no extra body read and charges no normal acquisition
bytes. These are retained-source acquisition counters, not a syscall meter of
failed/discarded read attempts. The normal 4 MiB acquisition allowance is unchanged. A consistent
`importMembershipScope:"includes-staged-large-roots"` reporting profile permits
up to the existing joint 8 MiB membership ceiling; malformed or historical group
metadata remains unknown. This reporting enum grants no private admission.

A reference labeled `collected-for-large-input-analysis` records acquisition
purpose only. It does not assert successful parsing or behavior coverage. Legacy
`pending-large-worker` remains reserved for an explicitly requested generic large
heuristic worker; the typed worker's status/counters are reported separately.
 Fixed `bundlerModulesModeled:false`
and false execution/installation flags prevent interpreting successful acquisition
or parsing as a bundled-runtime model or installation authorization. Missing
historical counters remain unknown in public projections. Source bodies and
private root lists are excluded from the public large-mode projection.

An authored example is a 1.25 MiB inert comment followed by a declared
`INPUT_COMMAND` read passed to `execFile('node',['--eval', value])` under supported
CommonJS metadata/package context. The new mode can link that interpreter-code
operand; the same bytes with a script filename replacing `--eval` remain argv
data. Caller-unknown findings stay conditional may-flows, not intent, attacker
control, actual secret values or completed execution. Existing BLOCK findings
remain authoritative, runtime review/installation holds remain, and Jev is
original-only and advisory. This feature supplies no accuracy or score claim.

Verification uses authored inert fixtures only: byte boundaries, format and proof
mismatches, same-source argv/shadowing negatives, independent ledgers, normal
import bounds, huge AST/cancel/admission cases, source-only public projection,
CLI/MCP and pinned SDK propagation, original-only preview/mock extrema/failure
and full static-report/fresh-policy invariance. No original/private-case source, labels or original-case SDK evaluation calls
were used in development.
