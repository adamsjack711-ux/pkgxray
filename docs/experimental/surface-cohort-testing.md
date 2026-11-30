# Captured-local surface cohort testing

`validate-surface-cohort.js` provides the captured-snapshot counterpart to npm's
large-cohort workflow. It calls the actual Actions, skill/plugin, Rust/Go and
VSIX update scanner APIs, retains every selected entry, binds inputs to hashes,
and records source coverage and observed verdicts. It does not obtain remote
repositories/archives or inherit npm's calibration claims.

## Prepare and pin a cohort

Put source snapshots below the manifest directory; keep the manifest and results
outside each captured tree. Exported source trees are preferable to live working
repositories. Links, special files, changed reads and escaped paths are rejected.
A Rust/Go manifest target captures its containing source directory, because the
scanner can inspect sibling build/configuration/source files. VSIX captures both
archives together. No target program, shell, interpreter, build or install runs.

```json
{
  "schemaVersion": 1,
  "entries": [
    {"id":"workflow-01","surface":"actions","targetPath":"captures/project"},
    {"id":"skill-01","surface":"skills","targetPath":"captures/skill"},
    {"id":"cargo-01","surface":"rust-go","targetPath":"captures/rust/Cargo.lock"},
    {"id":"vsix-01","surface":"vsix","targetPath":"captures/update.vsix","baselinePath":"captures/baseline.vsix"}
  ]
}
```

```sh
node scripts/validate-surface-cohort.js --manifest cohort.json
```

Default mode is an **offline plan**. It captures source bytes and prints each
`observedSourceSha256` without calling a scanner. Review the selected captures,
then put that digest in each entry's `sourceSha256`. The runner does not rewrite
the manifest or automatically accept an observed pin during a scan.

```sh
node scripts/validate-surface-cohort.js --manifest cohort.json --run --output new-results.json
```

Actions may explicitly use the separate larger Node-entrypoint scope:

```sh
node scripts/validate-surface-cohort.js --manifest cohort.json --run --inspect-large-entrypoints --timeout-ms 60000 --output new-large-results.json
```

The flag applies only to Actions entries, never changes capture/source pins, and
does not enable acquisition, vulnerability services or Jev. Reports declare the
requested mode and preserve source-free staging/inspection counts and status.
Defaults and other surfaces stay unchanged. Treat it as a broader analysis scope,
not an accuracy improvement measured on an unchanged scanner configuration. The
ordinary outer capture/worker deadline still applies; the example allows time
for the inner large-source worker's separate bounded phase. Entries cannot set
their own worker limits or hidden scanner options in the manifest.

`--run` requires an exact pin match before scanning. Captured bytes are copied
into a fresh private temporary directory and only that copy is scanned. The
same source observations therefore bind the digest and scanner input; the
runner does not scan a subsequently changed original working tree. This is not
an operating-system freeze or a claim that a multi-file capture is atomic.

The SHA-256 recipe version is `surface-cohort-v1`: surface/selector, ordered
role, directory names, relative file names, byte lengths and file SHA-256 hashes.
Ordering uses deterministic JavaScript string comparison. VSIX binds archive
roles separately. Empty directories are preserved and included. Changing the
Rust manifest selector or either archive changes the pin. Source identities may
add a declared `kind` (`git`, `archive`, `directory`), hex `revision`, and/or
`originSha256`; these declarations do not authenticate an upstream publisher.

## Defaults and evidence

All scanner work is offline: vulnerability queries, Cargo artifact acquisition
and Jev are disabled. Workers additionally deny supported network/process APIs.
The runner accepts no live/enrichment/key/transport configuration from manifest
entries. It never imports target modules. These are application-level guards,
not a general OS sandbox; mounted/network filesystems are not a supported capture
source. Scanner-specific limitations and semantic REVIEW holds remain in force.

Rust/Go rows also retain a fixed `coverage.goSourceSignals` projection when
available: selected file/byte counts, matched/abstained/excluded/budget counters
and fixed reader ceilings. Unknown text fields are dropped and malformed
counters become null. Its complete/native-behavior/graph flags remain false;
collection and source-subset inspection are separate from execution coverage or
accuracy measurements.

Results retain manifest/build/source-revision identities, per-entry expected and
observed source hashes, capture sizes, observed SAFE/REVIEW/BLOCK, categorized
finding counts and coverage counts. VSIX artifact hashes/sizes are projected
separately. Source maps, snippets, raw commands, original paths, request bodies
and parser error messages are not returned. Failure categories are generic.
Temporary snapshots are deleted after worker completion or termination.

The `coverage.complete` projection preserves the scanner's own combined flag;
it is not a uniform collection-only metric across surfaces. Actions and VSIX
retain false for unsupported runtime semantics even when selected reads finish.
Skipped counts may count reference attempts rather than distinct physical files.
VSIX additionally reports fixed-category omission counts, separating hash-only
inventory from budget, format and unsupported-language omissions without source
paths or text. Do not convert these flags/counts into detection or safety rates.

`expectedLabel` is optional and defaults to `unlabelled`. `benign` and `malicious`
are **manifest assertions**, not independently verified ground truth. Counts by
declared label remain observations: an unlabelled BLOCK is not a false positive,
a popular/assumed benign package is not certified harmless, and REVIEW is not a
confirmed malicious detection. No accuracy metrics are inferred (`metrics:null`).
Use separately adjudicated labels and the labelled fixture benchmark for quality
gates; this runner's exit status covers execution completeness, not detector accuracy.

No failed case is replaced. Errors and cases not run because of the overall
budget remain in the selected denominator. CLI exits nonzero for errors or
unprocessed entries. Output uses exclusive creation and refuses to overwrite an
existing results file.

## Bounds

- At most 1,000 entries from a 1-MiB manifest; scans run sequentially.
- Each captured entry: 5,000 directory entries, 1,000 files, depth 32,
  32 MiB per file and 64 MiB total bytes, including both VSIX archives.
- Per-entry capture plus scan deadline: 15 seconds by default; operator CLI
  `--timeout-ms` may select up to 60 seconds.
- Overall default: 15 minutes; `--total-ms` may select up to one hour. Remaining
  cases are explicitly `not-run` when the overall budget ends.
- Analysis worker heaps are bounded; Buffer/native RSS is not a whole-process
  memory limit. Input byte budgets are separate.

```sh
node --test test/surface-cohort.test.js
```

The inert tests cover all four scanner routes, deterministic/pinned snapshots,
retained failures, path/link refusal, source/error redaction, deadlines, byte
limits, label accounting and no-network defaults. They are implementation tests,
not an external benign/malicious cohort or a detection-accuracy measurement.
