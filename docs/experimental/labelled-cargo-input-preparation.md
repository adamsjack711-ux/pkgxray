# Private original Cargo input preparation

`scripts/prepare-labelled-cargo-input.js` is evaluation infrastructure, separate
from scanner runtime. It prepares bounded original text for a later fresh source
adjudicator. It never classifies, assigns labels, invokes the scanner/Jev/compiler,
downloads inputs or executes package code. This implementation was developed and
tested using inert archives only. It does not authorize opening reserved inputs.

Actual use requires a frozen detector/case selection and a separately approved,
hash-pinned preparation contract. The freeze alone grants no extraction or
scanner authority. Existing acquisition receipts and opaque inputs remain intact.
The reviewer who has seen detector implementation is not a blinded adjudicator.

The CLI takes exactly four explicit arguments:

```
node scripts/prepare-labelled-cargo-input.js \
  --contract /private/contract.json --contract-sha256 SHA256 \
  --candidate-freeze /private/freeze.json --candidate-freeze-sha256 SHA256
```

The library exports `prepareLabelledCargoInput` with the corresponding
`contractPath`, `contractSha256`, `candidateFreezePath` and
`candidateFreezeSha256` fields. JSON cannot select commands, callbacks, modules,
classifier settings or increased limits. POSIX only; Windows is rejected before
native archive operations. Pure listing/schema checks are portable.

The contract has `schemaVersion: 1`,
`kind: "approved-source-preparation-only"`, canonical absolute `archivePath`,
`outputPath`, `workspaceParent`, exact `name`/`version`, lowercase SHA-256
`archiveSha256`, `selectionReceiptSha256` and `candidateFreezeSha256` fields.
Optional `expectedWholeFilePins` contains `{relativePath, sha256}` entries.
These pins must match selected original raw bytes before any payload is released;
missing, omitted or mismatching files fail without a substitute. A whole-file
pin does not authenticate an archive.

The freeze has `schemaVersion: 1`,
`kind: "frozen-cargo-source-evaluation-candidate"`, full `candidateRevision`,
`candidateBuildId`, matching `selectionReceiptSha256`, and a matching `cases`
entry with `archivePath`, `archiveSha256`, `sourceBodiesOpened: false` and
`labelsPending: true`. Other freeze metadata remains bound by its hash. False
extraction/evaluation authorization flags in a freeze are not approval; the
separate preparation contract is required.

Input metadata/archive files must be canonical regular single-link 0600 files
with immediate canonical 0700 parents. Scratch and output parents must be
canonical 0700 directories; ordinary ancestors such as `/Users` need not be
0700. Existing output files are never replaced. Scratch uses an exclusive 0700
workspace and a copied 0600 archive, retaining the original opaque file unchanged.

A trusted Node child runs with explicit private HOME/TMPDIR/XDG directories,
fixed PATH/LANG/LC_ALL and no inherited model keys, proxy or loader environment.
The existing hash-bound Cargo subprocess/network preload permits exactly one
`/usr/bin/tar` listing, one extraction and one `/bin/chmod` normalization.
Everything else is denied by that guard. A 15-second absolute outer watchdog
kills only that child's newly detached POSIX process group, including native
utility descendants. Inner operations use the remaining deadline too. The internal
child entry requires its generated preload nonce, exact private workspace/job
shape and finite deadline; it independently rechecks original contract/freeze
pins and case binding before archive operations. A direct unpreloaded `--child`
invocation is rejected before reading a job. The parent validates an exact
bounded scalar worker-result schema and constructs a fixed whitelist for stdout.
This is
a bounded trusted-tool process boundary, not an OS sandbox or RSS limit.

Limits are 8 MiB archive, 1 MiB listing, 2,000 inventory entries, 32 MiB expanded,
200 attempted text files, 256 KiB/file and 8 MiB attempted source bytes. Exact
`name-version` archive root and root Cargo.toml are mandatory. Listings reject
links, special files, duplicate/case/NFC aliases, traversal, portable-path
violations and file ancestors. Materialized type/size inventory, including
implicit directories, must exactly match the validated listing. No unexpected
files may enter the payload. Archive hashes are checked before and after;
bounded source reads use O_NOFOLLOW plus stable link/device/inode/size/time
checks. Scratch is deleted on success or failure. Cleanup restores owner directory
permissions through trusted Node filesystem calls, without another subprocess,
and must complete before the private payload is released.

Source selection is fixed and deterministic: root manifest first, then sorted
Cargo text extensions and README/LICENSE/Makefile. Sensitive paths, native
suffixes, other file types, binary data, invalid UTF-8 and budget omissions stay
explicit unknowns. Attempted reads count toward budgets even when decoding
fails. This is not a full language or crate-content interpretation.

The exclusive 0600 private JSON contains provenance and caps, full bounded
path/type/size inventory, selected `{relativePath, rawSha256, bytes, text,
utf8BomPresent}` records, omission status records and limitations. Text uses
fatal UTF-8 decoding with BOM preservation and is checked to round-trip to the
original raw bytes. Root manifest identity is recorded separately; a BOM or
unsupported manifest syntax remains unresolved without stripping/replacing text
or asserting a package mismatch or safety. Caller-supplied archive hash authority
does not establish publisher or historical human-audit byte identity.

`labelsPending` stays true, and analysis/source adjudication/execution flags stay
false. Successful stdout contains only fixed counts, booleans and payload hash;
errors are categorical and contain no source paths/content. Source payloads must
stay outside Git and model requests until a later explicit adjudication contract.
