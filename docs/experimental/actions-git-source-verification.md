# Captured Actions source and Git object consistency

The trusted library API can verify captured Actions text against a separately
supplied full Git revision and a bounded raw-object proof:

```js
const { scanGithubActions } = require("../../src/actions-scan");
const result = await scanGithubActions("/canonical/action/source", {
  expectedGitRevision: expectedFullLowercase40Hex,
  gitObjectProof: previouslyAcquiredRawObjectProof,
  jevReview: "preview",
  jevOptions: { apiKey: "" }
});
```

The revision and proof must both be supplied explicitly by trusted in-process
code. Neither is discovered in project configuration. They are not new CLI/MCP
arguments, arbitrary URL inputs, credential parameters or automatic acquisition
callbacks. Other local surface routes reject these proof options. Ordinary
scans without either input keep their existing behavior.

After bounded, link-safe collection, every captured source and staged large
entrypoint is checked against the commit/tree/blob proof **before** worker
classification, ordinary auditing or Jev. A missing selected path/tree, changed
blob, wrong revision, unsupported proof or exceeded verification bound throws a
source-free `GIT_PROOF_*` error. No mismatched source is reviewed by Jev. The
helper's [exact schema, format and limits](git-object-proof.md) apply independently
of collector limits; requested verification never accepts a prefix as a complete
blob. Text is re-encoded exactly, so a collector-decoded BOM discrepancy fails
rather than being normalized into a false byte match.

`sourceCoverage.gitObjectIntegrity` exposes request status, revision/root object
IDs and bounded counts. `selectedPathsVerified` describes only the supplied
captured source bytes. `treeInventoryComplete` describes reachable tree objects,
not acquisition or verification of all blob payloads. It may be false while all
selected source paths verify; an unprovided subtree cannot verify a selected
path below it. `wholeRepositoryVerified` and `publisherAuthenticated` stay false.
Public MCP/cohort projection strips all raw proof, source and path-valued fields.
Existing source-file citations retain their ordinary provenance role.

This is legacy Git SHA-1 object-ID consistency, not a claim of SHA-1 collision
resistance, repository membership/origin authentication, signature validation,
archive SHA-256 integrity, runtime safety or complete source/dependency coverage.
The separate [pinned root-artifact SDK](actions-pinned-artifact.md) adds a caller-supplied
archive SHA-256, fixed acquisition/identity constraints, bounded extraction and
exact source handoff. Those checks are not supplied by this primitive alone. Workspace-relative remote composite references cannot silently
become action-repository-relative references.

A verified selected source leaves the entire static report and authorization
unchanged. REVIEW holds and existing BLOCK findings remain; installation is not
authorized. Jev still receives only selected original source when explicitly
requested, never the raw commit/tree proof. Synthetic tests cover selected-only
partial trees, byte mismatch, BOM mismatch, early worker/model rejection, public
projection and unchanged static policy. No Git executable, target program,
archive acquisition or live model request is used by this verifier.

This primitive alone does not earn an integrity point. The subsequent
[root-artifact integrity assessment](../../validation/actions-pinned-integrity-2026-11-30/README.md)
credits the complete supported SDK path and raises Actions to 6/10 under the
unchanged [maturity target](maturity-target.md). Unpinned local scans do not
inherit archive verification, and publisher/safety/installation claims remain false.
