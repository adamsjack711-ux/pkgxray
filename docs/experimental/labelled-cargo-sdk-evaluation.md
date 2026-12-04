# Private frozen Cargo SDK evaluation

`scripts/evaluate-labelled-cargo-input.js` is evaluation infrastructure, separate
from scanner runtime. It was developed against inert archives only. It does not
authorize executing reserved cases, unsealing labels or computing accuracy.
Actual use requires a separately approved, hash-pinned execution contract after
preparation and independent source adjudication. Code-aware implementers are not
blinded source adjudicators. No detector/runtime/pointer changes are made here.

The POSIX-only CLI requires exactly:

```
node scripts/evaluate-labelled-cargo-input.js \
  --contract /private/execution.json --contract-sha256 SHA256 \
  --candidate-freeze /private/freeze.json --candidate-freeze-sha256 SHA256 \
  --candidate-root /trusted/clean/frozen-detector
```

The exported `evaluateLabelledCargoInput` takes those five corresponding camelCase
fields. Candidate root is an explicit operator argument matching the pinned
freeze; case payloads never choose modules or target executables. The fixed SDK
module is `src/surface-scans.js` beneath that verified trusted project root.

The exact contract fields are `schemaVersion: 1`,
`kind: "approved-frozen-cargo-sdk-evaluation-only"`, `candidateFreezeSha256`,
`selectionReceiptSha256`, `candidateRevision`, `candidateBuildId`, `labelFilePath`,
`labelFileSha256`, `workspaceParent`, `receiptPath` and `cases`. Cases contain
exactly `caseId`, `name`, `version`, `archivePath`, `archiveSha256`, `archiveBytes`,
`preparedPayloadPath`, `preparedPayloadSha256` and exclusive `resultPath` fields.
All inputs/outputs are canonical absolute paths with immediate 0700 private
parents and regular single-link 0600 files. Outputs never replace existing data.
JSON cannot choose callbacks, options, modules, tools, model keys or raised caps.

The frozen candidate uses the preparation freeze schema,
`kind: "frozen-cargo-source-evaluation-candidate"`. Its candidate root/revision,
build, selection pin and complete ordered case-ID/archive-path/hash/size set must
match the approved contract. A missing, reordered or substituted case is rejected.
At most 32 cases are supported; every selected ID remains in the private terminal
denominator. Cases begin `notrun`; individual input/SDK/harness failures become
`error`; actual returned and validated reports become `result`. Reports can retain
partial/unsupported coverage. No error, absence or not-run case becomes SAFE.

Before and after evaluation, fixed trusted `/usr/bin/git` commands check clean
HEAD/status with hooks and fsmonitor disabled, bounded output and minimal Git
environment. The actual candidate `artifact.computeBuildId` must match the frozen
build before and after too. A freeze is a pin, not preparation/execution approval.
The helper hashes the sealed label file as raw bytes before and after all case
terminals. It never UTF-8-decodes or parses that file, even after completion.
Label interpretation remains a separate later operation.

Each case receives its own exclusive 0700 workspace and a stable checksum-verified
0600 archive copy. A trusted Node child uses fixed PATH/LANG/LC_ALL, private
HOME/TMPDIR/XDG and no inherited proxy/model/loader environment. The existing
hash-bound Cargo guard permits only two fixed tar commands and one permission
normalization command, denying other network/subprocess operations even if the
SDK catches the exception. Logs are private 0600 files initialized by the parent.
The parent always reconciles fixed denied/tar/permission counts after child reap,
including early errors and timeouts. Unreadable/unavailable counts remain null,
never an inferred zero. Public command/denial totals also remain null whenever
any selected row has an unknown corresponding count. Denied attempts invalidate
the case.

A 15-second outer deadline kills only the newly detached trusted child's own
POSIX process group, including native descendants; output pipes are capped at
16 KiB and the child is reaped. The internal worker requires a nonce from its
generated preload, exact private job shape, finite deadline and independently
revalidated original contract/freeze pins. A raw `--worker` invocation without the
trusted preload is rejected before reading its job. The whole helper is bounded
by `(frozen case count + 2) * 15 seconds`, with bounded metadata and per-case work.
Private metadata is capped at 1 MiB, prepared/full-result JSON at 64 MiB and
source-comparison metadata at 16 MiB. A missing comparison cannot count as a
valid evaluation. These are trusted-tool/data boundaries, not an OS sandbox or RSS guarantee.

The worker constructs a synthetic pinned Cargo.lock and invokes the actual
frozen `scanLocalSurface('rust-go', lock, ...)` with fixed `verifyArtifacts: true`
and `vulnerabilityCheck: false`. Its trusted download closure copies only the
sealed, rehashed archive after checking the exact registry URL and destination.
No URL is fetched. Jev options are omitted entirely: this SDK has no `off` value.
No Jev result is permitted and all network attempts are denied.

Prepared input pins, archive/name/version/freeze/selection identity and raw UTF-8
source hashes are validated before invoking the SDK. Metadata paths use Cargo's
portable-path validator for matching only; they are never filesystem load paths.
All overlapping captured artifact source must exactly match prepared original
text and raw SHA-256, including BOMs and line endings. A normalization/BOM mismatch
is an explicit error; no text is substituted. Missing prepared files, actual
unannotated files and prepared omissions stay in private comparison metadata.
Unsupported source remains visible through actual coverage and Rust status counts.

Every returned SDK object is serialized in full to a private exclusive 0600 raw
result, with a 64-MiB prospective cap and hash/size seal. A cap failure produces no
fabricated or truncated report. The parent preserves a sealed complete report
even when subsequent text, authorization or boundary checks fail. It recomputes
the frozen `authorizationFor` policy and requires the actual false install/allowed
flags; report verdict alone is insufficient. Synthetic lock-only reports remain
SDK returns but contribute zero original source-body captures. Separate metrics
record `sdkInvoked`, `sdkReturned`, archive verification, identity match, captured
original source files and Rust statuses. `originalArchiveVerified` means the exact contract checksum passed the actual SDK;
it does not establish historical incident-original or human-audited byte identity.
Interrupted invocation/return and missing
boundary counts remain explicitly unknown where they cannot be established.

Private receipts preserve full selected denominators, terminal errors, actual
report verdicts/hashes and comparison omissions. Candidate/label integrity failure
invalidates the run without rewriting actual reports or their verdicts. Every row
has `evaluationValid` and `invalidatedByGlobalError`. Public stdout contains only
fixed counts/hashes/booleans, a categorical global error and `runIntegrityVerified`;
`validResults`/`validEvaluationVerdicts` are separate from returned-report verdicts.
An invalidated run cannot imply successful valid evaluations. No source, paths,
case IDs, label contents, accuracy estimates or maturity scores enter stdout.

## Explicit preparation provenance links

The legacy single-freeze contract remains unchanged and strict. A derived SDK
freeze can instead use the optional contract field `preparation`, containing
exactly `freezePath`, `freezeSha256`, and ordered `contracts` entries with
`caseId`, `path`, and `sha256`. The SDK freeze must carry the matching
`preparationFreeze: {path, sha256}`. Each independently pinned preparation
contract must bind that original freeze, the same selection, original archive,
name/version, and prepared output path. Both freezes must bind the same candidate
root/revision/build and ordered archive set. Derived case records additionally
bind name/version and the prepared payload path/hash. Any optional identity fields
in the original preparation freeze must agree too.

This link preserves the original preparation freeze and payload without rewriting
their provenance. The worker requires the payload's actual preparation-freeze
hash, original archive byte count, and all other identity fields to agree before
SDK invocation. Missing or conflicting links never silently fall back to another
freeze. The caller must separately approve all metadata hashes; this API does not
supply approval or publisher authentication.

Worker shutdown now retains capped partial stdout/stderr after child close and
checks disappearance of its owned process group within five seconds. After a
closed worker, a still-live owned group is explicitly killed before that wait;
already-gone groups are never signaled again. Case raw
report recovery uses a fresh 30-second retention window after reap, separate from
the execution deadline. Complete returned reports are saved before parsing or
subsequent validation. Retention or teardown uncertainty preserves the owned
case workspace instead of deleting its remaining evidence. Cleanup failures are
recorded with the preserved private workspace. Successful cases still clean up.
Labels remain raw-hash-only, and global integrity failures invalidate evaluation
without rewriting returned reports or verdicts. Metadata/source/output caps and
the frozen detector are unchanged. Filesystem calls are bounded by byte/work caps
and deadline checks, not an OS-level filesystem timeout or sandbox guarantee.
