# Root Actions pinned archive SDK

`src/actions-artifact.js` exports `scanPinnedGithubAction(input, options)` for one
explicit public GitHub **root action**. It is an experimental SDK adapter, with
no new CLI or MCP route. It does not resolve tags, choose a version, fetch Git
proof objects, authenticate a publisher or authorize installation.

```js
const { scanPinnedGithubAction } = require("./src/actions-artifact");
const result = await scanPinnedGithubAction({
  owner: "example-owner",
  repository: "example-action",
  revision: externallyPinnedLowercase40Hex,
  expectedArchiveSHA256: externallyPinnedLowercase64Hex,
  gitObjectProof: previouslyCapturedRawGitProof
}, { jevReview: "preview" });
```

Member/tree paths may contain the ordinary ASCII `@` character, including scoped
namespace segments. GitHub owner/repository URL names retain their stricter
character policy and do not admit `@`. This is general filename support, with no
license-path or package-specific exceptions.

Both pins and the raw proof are explicit operator inputs, not discovered in the
audited project. Nonempty `actionSubdirectory` is rejected. Inputs/options must
be own-data records without custom prototypes or accessors. The adapter snapshots
scalar pins and validates all raw commit/tree objects, modes, portable names,
relationships and proof budgets **before any acquisition**. A frozen proof
snapshot prevents later caller mutation from changing the checked assertion.
`prepareGitObjectProof` exposes the bounded snapshot and tree inventory metadata;
it does not establish selected-byte verification. GitHub API JSON is not assumed
to contain raw Git commit payloads. See [the proof scope](git-object-proof.md).

Acquisition uses the exact HTTPS URL
`https://codeload.github.com/OWNER/REPOSITORY/tar.gz/REVISION`, with public socket
DNS validation, no redirects, credentials, custom headers, arbitrary URLs or
fallbacks. The archive is retained temporarily in a private 0700 directory as an
exclusive 0600 regular, single-link file. Its full bounded SHA-256 must match the
external pin before listing, extraction or source parsing.

The only supported archive wrapper is the exact case-sensitive
`REPOSITORY-REVISION/` root. All members must lie beneath it; no alternate root
is selected or renamed. Listing validation rejects links/special files,
duplicates and case aliases, file/directory ancestor conflicts, unsafe paths and
unsupported modes. Portable member segments use ASCII letters/digits/dot/
underscore/hyphen/at-sign (`@`), reject `.git`, dot/parent components, trailing dots and Windows
device names, and are limited to 255 bytes. Repository paths have at most 32
components; archive paths including the wrapper are limited to 4096 bytes. Exactly one regular root
`action.yml` or `action.yaml` is required. Nested-only actions and ambiguous root
metadata fail without a search fallback.

Trusted system tar performs bounded listing and extraction. Pinned `/bin/chmod`
normalizes owner permissions. A separate no-follow materialized inventory must
match every expected file/directory, per-file size and aggregate bytes, with no
extra entries, missing entries, links or special files. Archive canonical path,
inode, size, timestamps and full checksum are checked again after extraction.
This is a private staging and consistency boundary, not an atomic filesystem
sandbox against hostile same-user mutation. Initial trusted-tool support is
POSIX; Windows is rejected. No target executable, compiler, installer or build
hook is invoked.

The scanner receives forced `sourceContext: "action-repository"`, canonical root,
revision and frozen proof. General SDK options cannot override them. Repository
`.github/workflows` files are not interpreted as consumer workflows. Composite
`uses: ./...` remains caller-workspace-relative and unresolved; repository decoys
are not admitted. Main/pre/post and supported action-path-anchored scripts retain
existing guarded collection. Every captured normal/large source must match its
original Git blob before workers, classification or Jev handoff. A stripped BOM
fails the exact-byte proof; bytes are never repaired or normalized to make a pin
match. Unsupported imports, runtime semantics and missing references remain gaps.

Fixed acquisition limits are 8 MiB compressed, 32 MiB expanded, 2000 entries and
1 MiB tar output. One 15-second artifact-stage deadline covers download, hashes,
listing, extraction, permission normalization and final inventory. One 30-second
outer deadline also covers scanning and optional bounded large-entrypoint work.
Caller cancellation propagates through download and trusted subprocesses. Bounds
can only be lowered. Existing Actions source and large-worker limits are retained.
This does not claim synchronous filesystem-call preemption or descendant process
containment.

Jev is off by default. Only an explicit `preview` is supported; `live` is rejected
before acquisition. Preview uses an empty API key unless the trusted caller
explicitly supplies a string key, so it does not open the operator credential
file. It receives only the scanner's original selected source excerpts. No Git
proof or derived archive metadata is added to model state. The static report and
actual authorization policy are unchanged by preview. `allowed`,
`installationApproval` and `assessment.installationAuthorized` remain false.

The source-free `pinnedActionArtifact` metadata reports archive SHA-256/bytes,
validated inventory counts and root selection. `publicPinnedActionArtifact`
projects only these fixed fields, bounds counts, and requires requested/hash/
count consistency before exposing verification. Unknown/raw proof/source/URL/path
fields are discarded; repository/publisher/whole-repository verification remain
false. Git selected-path verification and tree inventory completeness are separate
fields. Neither implies all blob contents or references were analyzed. SHA-1 is
used only as legacy Git object identity, without a collision-resistance claim;
the independent archive SHA-256 pin does not authenticate a publisher either.

Failures return no partial verified scan and no fallback. Error messages/codes
are categorical `ACTIONS_ARTIFACT_*`; proof failures may carry a categorical
`proofCode`. Target paths, URL contents, source, tool stderr and operating-system
errors are not exposed. Cleanup failure is categorical `CLEANUP` and fails closed.
Temporary staging is removed on success/failure when the host permits removal.

A separate third function argument is a **trusted in-process test transport**,
not JSON/configuration or an audited-project option. Exact URL policy runs before
it is invoked. It exists for inert fixture tests; the production default uses the
bounded HTTP downloader. Tests generate inert USTAR/gzip and raw Git objects in
JavaScript, perform no real acquisition or model request, and exercise layout,
links, byte limits, post-extract mutation, pins, malformed proofs, caller mutation,
abort/deadlines, cleanup redaction and preview/policy invariance. Early test
attempts exposed cleanup-without-signal and numeric AbortError-code handling;
these were fixed, and the pre-context workflow-count failure was resolved by the
explicit repository-context dependency. A later preview assertion used a
nonexistent metrics field and was corrected to the actual preview schema.
No score increase, real-source accuracy result or release is established here.
