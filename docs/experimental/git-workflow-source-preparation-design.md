# Prospective private Git workflow source preparation

This design precedes implementation, from source `b5b549ccd`. It follows the
[labelled evaluation protocol](labelled-evaluation-protocol.md). It authorizes no
acquisition, reserved-source opening, adjudication, scan, model use or score change.
Implementation and tests use only inert `gitProofFixture` objects. Existing opaque
Megalodon inputs and all earlier receipts remain unopened and unchanged.

## Identity and authority

A separate opaque acquisition must occur only after the caller freezes a clean
candidate and exact case selection. A later, explicitly approved preparation
contract pins each acquired GitHub **Git blob API JSON response** by raw SHA-256,
its selected workflow path and expected blob SHA-1, plus an independently supplied
full commit/raw-tree proof and proof-file SHA-256. A JSON `sha` field alone is not
proof: recompute the raw Git blob object ID and verify every selected original
byte through the fixed trusted `src/git-object-proof.js` verifier.

This is exact selected Git source identity. It does not verify an archive SHA,
GitHub endpoint origin, repository/publisher authenticity, SHA-1 collision
resistance, every repository blob, runner execution or source behavior. Missing
or mismatching bytes stay not run; no alternate path, reconstruction, truncation,
normalization or same-name replacement is permitted.

## Fixed API and schemas

Planned CLI and exported `prepareGitWorkflowInput` accept exactly `contractPath`,
`contractSha256`, `candidateFreezePath`, `candidateFreezeSha256` (CLI kebab-case
flags). JSON cannot choose modules, callbacks, commands, source parsers or limits.
There is no network, subprocess, Git command, archive extraction, YAML/AST/behavior
parser, scanner, compiler, target execution or model invocation.

Contract schema1 has exact fields `kind: "approved-git-workflow-source-preparation-only"`,
`candidateFreezeSha256`, `selectionReceiptSha256`, `outputPath`, and `cases`.
Each case has `caseId`, full `expectedRevision`, `proofPath`, `proofSha256`, and
`selectedFiles`. Each selected file has exact workflow `path`, `blobOid`,
`responsePath`, `responseSha256`. Paths describing source identity are metadata
only, never filesystem load paths. They must be portable direct files beneath
`.github/workflows/`, ending `.yml` or `.yaml`, with no traversal/case aliases.
Filesystem paths are canonical absolute paths explicitly supplied by the trusted
operator. Output must not alias any input.

The distinct freeze kind is
`"frozen-git-workflow-source-evaluation-candidate"`, schema1, with full
`candidateRevision`, `candidateBuildId`, `selectionReceiptSha256` and exact ordered
`cases[{caseId,expectedRevision,proofSha256,selectedFiles[{path,blobOid}]}]`.
Other provenance fields may remain hash-bound metadata, but cannot grant any
operation. Candidate metadata is pinned; this helper neither loads candidate code
nor independently certifies that checkout. Cargo freeze schemas are rejected.
The freeze itself is not preparation or evaluation approval.

## Byte and file discipline

All input JSON/proof files must be canonical regular single-link 0600 files in
immediate canonical 0700 parents. Ordinary ancestors need not be 0700. Reads use
O_NOFOLLOW/nonblocking descriptors, byte caps, exact byte counts and stable
link/device/inode/size/time/path checks before/after. Recheck input hashes and
identity before releasing the exclusive 0600 private output. Never replace an
existing output or earlier receipt; remove only this operation's output on error.

Git blob responses allow only the ordinary flat API fields sha, size, encoding,
content and optional node_id/url. Require base64 encoding, exact declared size,
strict canonical base64 after only documented CRLF/LF wrapping is removed, and
matching external blob OID. Reject duplicate JSON keys, unknown/truncation fields,
unsupported encoding, invalid UTF-8 and binary NUL data. No response URL is fetched.
Decode source using fatal UTF-8 with `ignoreBOM: true` and require byte-exact UTF-8
roundtrip. Preserve BOMs, CRLFs, whitespace and terminal newlines literally.

Ceilings: 8 cases, 32 selected workflow files total, 256 KiB/source file,
8 MiB selected source bytes, 512 KiB/blob-response JSON, 6 MiB/proof JSON,
256 KiB/contract or freeze, 32 MiB total input bytes and 64 MiB private payload.
The pure verifier's existing tighter raw commit/tree/object/depth bounds remain.
JSON nesting/key work is bounded at depth32/20,000 keys per document. A shared
15-second cooperative deadline is checked between bounded reads/hash/decode/proof
operations; synchronous filesystem/JSON/hash work is not OS-preempted. There is
no process/heap/RSS sandbox claim and no capability to raise these ceilings.

## Private payload, exposure and failure

Prepare all cases atomically: any missing, changed, malformed, mismatching or
budget-exhausted input withholds the entire payload. Original opaque files remain
unchanged. The private JSON includes frozen candidate/selection/contract/proof/
response hashes, exact commit and root-tree identity, and original selected
`{path,blobOid,rawSha256,bytes,text,utf8BomPresent,lineCount}` records. Citation
convention is explicit: one-based LF-delimited lines, preserving CR/BOM and a
terminal empty line. This is line indexing, not workflow interpretation.

All files remain original text; no synthetic excerpt, decoded stage or derived
program is substituted. Public stdout includes only fixed bounded counts,
booleans and payload SHA-256; errors are categorical without paths/content.
`labelsPending` stays true, source adjudication/evaluation/model/target/compiler
flags stay false. This source-bearing output is private and cannot go to live Jev.
A subsequent source adjudicator must start fresh without inherited detector,
results or developer context; this implementation agent cannot claim that role.
Adjudication and any later frozen evaluation require separate contracts. No
accuracy, independent-family, safety, empirical-maturity or publication claim
follows from preparation.

## Required inert verification

Use only `test/helpers/git-proof-fixture`: correct multiple workflow/case binding;
wrong response/proof/blob/commit/path/size pins; duplicate/unknown JSON fields,
invalid/wrapped base64, malformed/invalid UTF-8/NUL, BOM/CRLF exact roundtrip;
wrong Cargo freeze, selection mismatch, case aliases, stable-file links/modes/
mutation, input/source/count/deadline caps and output exclusivity/cleanup/privacy.
Instrument network/subprocess/scanner entrypoints to reject accidental calls.
Source-body/payload assertions operate on inert fixtures only. No actual case API
response or source blob is opened while developing this helper.
