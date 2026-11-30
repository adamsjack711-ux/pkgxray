# Existing VSIX comparison with optional Jev review

`src/vsix-scan.js` exports `scanVsixUpdate(beforePath, afterPath, options)`.
It adapts the existing local VSIX update-review prototype rather than replacing
its archive, comparison, metadata or import-inventory logic.

```js
const { scanVsixUpdate } = require("../../src/vsix-scan");
const result = await scanVsixUpdate("/snapshot/before.vsix", "/snapshot/after.vsix", {
  jevReview: "preview" // optional; default never calls Jev
});
console.log(result.decision, result.comparison.reviewId);
```

The two regular local files are captured once with bounded reads. The same bytes
feed the offline static worker and subsequent source collection. No extension
entrypoint, lifecycle script, shell command, extension host or target code is
loaded or executed. Archive bytes are held in memory, never unpacked onto disk.
The existing analysis workers keep `denyExternalEffects()`: network and child
process interfaces remain disabled inside those workers. The host adapter only
calls the existing Jev client after static comparison has completed.

The comparison worker retains its 45-second bound and one active comparison per
adapter process. Each underlying source worker retains its 15-second bound and
heap limits. An AbortSignal cancels comparison work and prevents advisory work.
Worker memory limits are not whole-process RSS limits; archive byte/decompression
limits provide separate input bounds. Invalid archives, identity disagreements,
malformed metadata, resource failures and cancelled work never become approvals.
Parser failures are exposed with a generic error because parser error messages
can quote malformed source bytes.

## Results and boundaries

`report`, `decision`, `sourceFiles`, `sourceCoverage`, `assessment` and optional
`jevReview` match the other experimental surface adapters. A prototype `safe`
comparison becomes REVIEW in this adapter because complete behavior, native code,
external dependencies, runtime downloads and publisher trust remain unresolved.
The new archive's static BLOCK remains BLOCK. Both `allowed` and
`installationApproval` are always false. No receipt or installation token is
produced. The baseline's original static verdict is reported separately; it does
not assert that the proposed archive still contains removed baseline findings.

`comparison` is a **projection**, containing static comparison/review identities,
engine/prototype build identities, artifact SHA-256 hashes and sizes, declared
extension identity/versions, raw comparison/static verdicts and counts. It omits
full source-valued diff rows, observed manifest values, import strings and
activation metadata. Source snippets occur only in standard finding `snippet`
fields. Remote callers must enforce operator-approved roots for **both** archive
paths and apply the existing `publicSurfaceResult` helper; it removes source maps,
finding snippets and Jev excerpt text. The trusted library/CLI JSON result still
contains collected source and should be treated as source material.

The original prototype's offline UI/review workflow is not imported or modified.
Its review identity stays independent of Jev probabilities, API availability and
advisory mode. The wrapper never records a demo Proceed/Decline decision.

## Source and Jev coverage

The adapter reuses exactly the files selected by the prototype's static scans:
supported JavaScript/TypeScript/JSX names, `extension/package.json`, README text,
supported tasks files and selected `.py`, `.rb`, `.ps1`, `.sh`, `.bash`, `.zsh`
script text. Before/after names receive distinct prefixes, such as
`before/extension/main.js` and `after/extension/main.js`. Each archive retains the
prototype's 100-file, 256-KiB-per-file and 2-MiB-total source budgets. Unsupported
languages, binary/native files, oversized inputs and other omissions are listed
with their archive side. Source coverage always remains incomplete.

The selected script suffixes use a separate non-npm pass inside the existing
offline worker. It preserves real file names/bytes for neutral text, comment,
hidden-Unicode and existing narrow Python dynamic-execution signals, while
excluding JavaScript-shaped behavior heuristics from these languages. Script
comments can contain prompt injections; reading a script is not evidence that
its interpreter, imports, shell expansion, external commands or complete behavior
have been modeled. An explicit unsupported-behavior hold remains even if script
text has no findings. Scripts share the unchanged source budgets and follow the
existing JS/manifest/document candidates, so they cannot displace earlier checks.
No interpreter, extension activation, build or target program runs. Jev preview
and explicit live sampling see the same selected script text after static checks;
advisory responses cannot alter those findings or authorization.

`jevReview: "preview"` uses the existing bounded excerpt selector without a
request. Explicit `"live"` calls the existing pinned TypeSafe model/endpoint with
the operator's key lookup, secret exclusions, request isolation, limits and error
redaction. It can upload selected before/after source and filenames. `jevOptions`
is a trusted in-process test seam, not a remote argument or artifact setting.
Jev classifies sampled prompt-injection text, not extension safety. Nothing in its
result can alter the static report, comparison identity or authorization hold.
See [the Jev contract](../integrations/jev.md) before enabling uploads.

The archive reader remains the existing conservative prototype: ZIP32 stored or
deflated members, 32-MiB compressed archive, 2,000 entries, 4-MiB per entry,
64-MiB aggregate expansion and a 200:1 expansion ratio limit. Links, unsafe names,
collisions, encryption, ZIP64/path overrides, CRC/size/header inconsistencies and
unsupported formats fail closed. This is not a general-purpose VSIX parser or a
marketplace signature verifier. Real-world compatibility, independent adversarial
review, complete import semantics and publisher authentication remain outstanding.

## Canonical input binding

The trusted surface host selects canonical paths for both archive sides. The
adapter carries each selected path into the descriptor reader rather than
letting a later normalization silently select a different source. The reader
checks the canonical path, regular-file status and descriptor/path inode before
reading bytes and checks canonical path, inode and stable metadata again before
returning them. An intermediate parent directory changed to a filesystem alias
therefore remains an explicit read failure, including for the baseline archive.

Legacy direct-reader relative paths and explicitly selected ancestor aliases
are normalized once when no trusted canonical constraint is supplied. Leaf
symlinks remain rejected. The archive/source byte budgets are unchanged. These
checks detect the supported persistent normalization/open/read retarget cases;
they are not an atomic filesystem sandbox, an `openat`/directory-descriptor
confinement guarantee or a freeze of the archive pair against every concurrent
filesystem mutation. Trusted capture/snapshot boundaries still matter.

## Provenance and checks

The minimal core snapshot is packaged under `src/vsix/`; its original file
hashes and local adaptations are recorded in `SNAPSHOT.json`. No UI, local server,
watcher, history store or desktop packaging was copied. The existing dirty source
worktree was read only and remains untouched.

```sh
node --test test/vsix-scan.test.js
```

Tests use inert synthetic archive pairs and mocked Jev replies, not installed
extensions. They cover copied-prototype behavior, deterministic comparison IDs,
mandatory holds, retained BLOCK, both source sides in preview, redaction, malformed
inputs, links, budgets, cancellation and extreme/advisory failure isolation.
These checks establish adapter behavior, not extension detection accuracy.

`sourceCoverage.omissionCounts` reports fixed categories without source paths or
snippets: content compared by hash only, native or opaque executable inventory only, unsupported
executable languages, static/adapter source budgets, invalid selected text and
scanner unavailability. Counts sum to `skippedFiles` across both archives. A
hash-only asset is an inventory observation, not a failed malware detection;
budget/format failures and unsupported runtime semantics still require review.
The combined `sourceCoverage.complete` flag remains false for the experimental
adapter and must not be interpreted as a collection-only success rate. The pinned
cohort runner preserves only recognized nonnegative counters in its projection.
`scriptTextFiles` counts selected before/after script text inputs; binary
executable-bit assets such as NUL-bearing lockfiles remain inventory only.


The copied core now lives under `src/` so normal package inclusion and recursive
scanner build identities cover every shipped worker/archive module. The original
snapshot paths remain recorded in `src/vsix/SNAPSHOT.json`. The original offline
UI stays in its separate worktree.
