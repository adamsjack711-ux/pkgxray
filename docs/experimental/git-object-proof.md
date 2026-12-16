# Bounded raw Git object consistency proof

`src/git-object-proof.js` is a pure offline primitive. It neither acquires nor
extracts a repository and never reads a target file, invokes a subprocess, or
executes source. Its initial purpose is to bind already captured source bytes to
an independently supplied full Git revision. This module alone does not improve
the Actions input-integrity maturity score or provide a full artifact adapter.

```js
const { verifyGitObjectProof } = require("./src/git-object-proof");
const result = verifyGitObjectProof({
  expectedRevision: externallyPinnedLowercase40Hex,
  proof: {
    version: 1,
    commitBase64: rawCommitPayloadBase64,
    trees: [{ oid: rawTreeObjectId, base64: rawTreePayloadBase64 }]
  },
  selectedSources: new Map([["dist/main.js", capturedOriginalBytes]])
});
```

The base64 values contain raw, uncompressed Git object **payloads**, without the
`type length\0` header. The verifier constructs that header using the actual byte
length and hashes the header plus exact payload. API-object JSON is not a raw
commit or tree. The expected revision is a separate caller input, never inferred
from the proof. The commit must have a unique first `tree` header and a separated
message; other header lines and continuations are checked structurally. This is
a tree-binding reader, not a certification of commit authors, signatures, parent
history, or every Git commit semantic constraint.

Every supplied tree is hash-checked and parsed from raw binary entries. Supported
canonical modes are `40000`, `100644`, and `100755`. Symlinks, gitlinks and other
modes are rejected. Entries must follow Git's byte ordering (directories compare
with a trailing slash), with no duplicate or case-fold-colliding names. Portable
segments contain only ASCII letters, digits, dot, underscore, hyphen and at-sign (`@`), up to
255 bytes. Empty/dot/parent segments, trailing dots, `.git` components and Windows
device names are rejected. Paths are repository-relative, with slash separators;
no path normalization or alternative spelling is performed. This deliberately
supports fewer names than Git itself.

`selectedSources` is a nonempty Map or own-property record. Values may be Buffer,
Uint8Array, or exact UTF-8 source strings. Byte views are copied; shared-memory
views and JSON-encoded Buffer objects are rejected. Strings with unpaired UTF-16
surrogates are rejected and otherwise encoded unchanged. A supplied BOM is
preserved: source capture that stripped a BOM fails the original blob hash.
Binary bytes are supported directly. Neither decoded source nor paths appear in
the success output or categorical `error.code`/message (`GIT_PROOF_*`).

A selected path must resolve through hash-checked supplied trees to a regular
blob whose Git hash matches its exact captured bytes. Unselected subtrees may be
missing. `selectedPathsVerified: true` means the supplied nonempty selection
matched; `treeInventoryComplete` means all reachable **tree objects** were
supplied. It does not mean all blob contents were acquired, every source was
selected, references were resolved, or behavior was fully analyzed. Unreachable
supplied trees, duplicate objects and unsupported structures are rejected.
Repeated subtree objects in a DAG are supported under a separate traversal budget.
`wholeRepositoryVerified` and `publisherAuthenticated` always remain false.

Git SHA-1 is used as the existing object identifier, with no collision-resistance
claim. Neither a matching revision nor an operator-supplied pin establishes an
origin, publisher, signature, trust, or safe execution. The separate [root-artifact SDK](actions-pinned-artifact.md) acquisition
adapter must independently require an expected archive SHA-256 and preserve
collection/reference gaps. This primitive performs no archive verification.

Fixed bounds are 256 KiB per commit/tree payload, 128 trees, 4 MiB combined proof
payloads, 2,000 parsed entries, 4,000 expanded DAG entries, depth 32 and path length
4,096 bytes. The selection is at most 100 paths, 4 MiB per source and 8 MiB total.
All bounds are internal constants. `publicGitObjectIntegrity` projects only fixed
IDs, capped counts and verification booleans, dropping raw proof/source/path and
unknown fields. An explicit requested flag is required for verification flags. Missing or poisoned counts remain null and cannot establish
verification. Caller metadata is not an authenticity boundary; only successful
verification establishes byte consistency.

Tests use inert generated raw objects, binary bytes, malformed neighbors, BOM
mismatches, partial inventories, portable-path/mode/order failures and resource
bounds. They require no Git command, compiler, target execution, network or Jev.

For acquisition preflight, `prepareGitObjectProof({expectedRevision, proof})`
validates the same complete bounded raw-object graph and returns a deeply frozen
raw proof snapshot plus source-free tree inventory metadata. It has no
`selectedPathsVerified` field and checks no selected blob contents. The snapshot
is an internal SDK handoff containing caller-supplied raw proof, not a public
projection. Selected bytes must still pass `verifyGitObjectProof` after capture.
