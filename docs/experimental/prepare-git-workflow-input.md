# Private selected Git workflow preparation

`scripts/prepare-git-workflow-input.js` implements the separately committed
[prospective design](git-workflow-source-preparation-design.md), following the
[labelled evaluation protocol](labelled-evaluation-protocol.md). It prepares only
operator-supplied opaque GitHub Git blob API JSON responses. It does not acquire
sources, extract archives, parse workflows, invoke a scanner/model/compiler, or
execute target code. Development and verification used inert Git fixtures only.

An operator must first freeze the candidate and exact selection, then separately
acquire opaque responses and approve a hash-bound preparation contract. The
freeze's distinct Git kind and exact ordered selections are mandatory; a Cargo
freeze cannot substitute. The preparation contract is operational authorization;
a freeze alone is not. Existing opaque archive receipts remain separate inputs
and are not read by this helper.

## Invocation and private schemas

The CLI accepts exactly these four options, each once:

```sh
node scripts/prepare-git-workflow-input.js \
  --contract /canonical/private/approved-contract.json \
  --contract-sha256 FULL_SHA256 \
  --candidate-freeze /canonical/private/freeze.json \
  --candidate-freeze-sha256 FULL_SHA256
```

The same four camel-case options are accepted by exported
`prepareGitWorkflowInput({contractPath, contractSha256, candidateFreezePath,
candidateFreezeSha256})`. There are no caller modules, callbacks, commands,
network providers, parsers, deadlines or limit options. The API snapshots its four
primitive data fields before asynchronous work; accessor/extra fields are rejected,
and later caller-object mutation cannot rewrite the pinned inputs or provenance.

The contract has exactly `schemaVersion:1`,
`kind:"approved-git-workflow-source-preparation-only"`,
`candidateFreezeSha256`, `selectionReceiptSha256`, `outputPath`, and `cases`.
Each case has exactly `caseId`, full `expectedRevision`, `proofPath`,
`proofSha256`, and `selectedFiles`. Each selected file has exactly `path`,
`blobOid`, `responsePath`, and `responseSha256`. Source paths are direct portable
`.github/workflows/*.yml` or `*.yaml` identity metadata, never filesystem loads.
Case IDs and selected paths cannot have case aliases.

The freeze has `schemaVersion:1`,
`kind:"frozen-git-workflow-source-evaluation-candidate"`, full
`candidateRevision`, `candidateBuildId`, `selectionReceiptSha256`, and ordered
`cases[{caseId,expectedRevision,proofSha256,selectedFiles[{path,blobOid}]}]`.
Additional provenance fields remain hash-bound metadata and grant no operations.
The helper pins candidate metadata; it does not load candidate code or verify the
candidate checkout. The operator must establish clean frozen candidate provenance
separately. The schemas cannot establish whether an operator actually froze a
selection before source exposure; preserve timestamped external receipts.

Each blob response allows only `sha`, `size`, `encoding`, `content` and optional
`node_id`/`url`. Encoding must be base64. CRLF/LF wrapping alone may be removed;
canonical decoded bytes must match both declared size and external blob OID.
Optional URL metadata is constrained to a matching GitHub blob API URL and is
never fetched. Duplicate/unknown keys, truncation fields, binary NUL, invalid
UTF-8, inconsistent proofs or byte pins withhold the entire output.

## Output and identity limits

The one exclusive private JSON payload records each literal selected source,
blob OID, raw SHA-256, byte count, BOM flag, line count, response hash/bytes,
commit/root-tree identity and proof hash. UTF-8 decoding is fatal and preserves
BOM, CRLF, whitespace and terminal newline bytes; encoding the literal text back
to UTF-8 must reproduce the original bytes exactly. Citations use one-based
LF-delimited lines, preserving CR/BOM and counting a terminal empty line.

The fixed stdout object contains only schema version, prepared boolean, case/file/
source-byte counts, payload SHA-256 and fixed pending/no-scanner/no-archive flags.
CLI errors contain only a categorical `GIT_PREP_*` code. Source paths/text, case
IDs, candidate pins and all provenance detail remain inside the private payload.
The API rejects with the same categorical errors. It returns no source payload.

Inputs must be canonical regular single-link 0600 files with immediate canonical
0700 parents. Stable nofollow/nonblocking FD reads compare device, inode, link,
size, time and visible path before/after; all input bytes and identities are
rechecked before exclusive output release. Output has the same private parent/file
requirements and never replaces an existing receipt. Before release, bounded
reads through its exclusive read/write descriptor compare every retained byte with
the encoded payload and compute the returned digest from those actual bytes.
Successful close and a final named-identity check are part of release. Close
errors remain categorical; failure removes only an output with this operation's
identity. An inability to verify/remove owned output is reported categorically
as `GIT_PREP_CLEANUP`. Consumers must wait for the successful hash-bearing summary;
this is not an atomic filesystem visibility transaction. This is defensive local I/O, not a
sandbox against a hostile privileged process continuously rewriting the filesystem.

Fixed bounds are 8 cases, 32 selected files, 256 KiB per source, 8 MiB source
bytes, 512 KiB response JSON, 6 MiB proof JSON, 256 KiB contract/freeze JSON,
32 MiB unique input bytes, 64 MiB payload, JSON depth32/20,000 keys, and a shared
15-second cooperative deadline. The verifier's tighter raw Git bounds also apply.
The deadline is checked between bounded operations; it does not preempt a blocked
OS call or synchronous JSON/hash work. There is no process/RSS sandbox claim.
Private filesystem integration tests skip Windows; its mode semantics are not a
validated deployment environment for this helper.

Selected Git object consistency is distinct from original archive authentication,
endpoint/publisher/repository authenticity, SHA-1 collision resistance or all-blob
coverage. Even complete tree inventory does not verify unselected blob bodies.
The payload retains these false scope flags, `labelsPending:true`, no adjudication,
no scanner and no model calls. Preparation opens selected source for later private
review; preserve an exposure receipt. Fresh independent adjudication and any later
frozen scanner evaluation require separate contracts. This helper yields no
accuracy, benignity, independent-family, score, release or audit claim.

## Inert verification

```sh
node --test test/prepare-git-workflow-input.test.js test/git-object-proof.test.js
npm run lint
```

Tests cover multiple case/path bindings, BOM/raw roundtrip, pin/proof/path/schema
mismatches, UTF-8/binary holds, JSON duplication/depth, size/count/deadline caps,
link/mode/mutation guards, API pin snapshotting, retained-byte/sync/close mutation checks,
exclusive output preservation/cleanup, categorical CLI
privacy and denied network/subprocess/scanner module imports. No real case input
is used by these tests.
