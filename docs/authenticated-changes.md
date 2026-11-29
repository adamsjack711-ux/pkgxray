# Local authenticated dependency observations (pilot)

`pkgxray changes snapshot` scans exact local npm archives and signs a bounded
observation envelope. Authenticated `pkgxray changes` verifies those envelopes
against independently selected project files, public keys and policies before
comparing them. Both commands remain advisory: **no installation is approved**.
There is no account, registry proxy, hosted service, Jev request or subscription.

This is a local CLI primitive for a future protected PR workflow. The existing
GitHub Action's raw `changes-*` inputs still consume caller-supplied observations.
They do not become an authenticated mandatory gate through this change. Protected
workflow integration, independent base/head checkout selection and immutable
operator configuration remain separate work. A PR must never receive a signing key.

## Prepare observations

Use a trusted checkout and Node executable, with a clean environment and no
preloads/loaders. The CLI refuses known contaminated runtime flags, but a preload
can execute before Node reaches that refusal. This check cannot establish that
the launcher or host is trustworthy.

Acquire artifacts separately during explicit online preparation using the
existing allowed-registry workflow. This command itself fetches nothing. Its
archive index maps every required lockfile location to an already acquired local
archive; a relative path resolves beside the index file:

```json
{"node_modules/alpha":"artifacts/alpha.tgz","node_modules/beta":"artifacts/beta.tgz"}
```

Every location must be present exactly once; extras and missing transitives fail.
The producer makes private copies, verifies strongest lockfile SRI and SHA256,
scans those copies, and checks the held bytes again. Package name, version and
dependency declarations must agree with the complete supported lockfile graph.
It reuses the existing quarantine scanner and receipt digests. No lifecycle
scripts or package code run, and no cache or install promotion is performed.

The independently provisioned local vulnerability file uses the bundle evidence
shape: `schemaVersion:1`, `issuedAt`, `validUntil`, and `packages` keyed by exact
`name@version`; every entry has its own validity and `vulnerabilities` array.
The signer is responsible for that dataset's acquisition and currency. A local
JSON file is not automatically an authenticated vulnerability database. Its exact
byte digest is committed to the envelope, and no hosted fallback is attempted.

The separate scan policy has `schemaVersion:1`, `issuedAt`, `validUntil`,
`scannerBuilds` containing the current runtime BUILD_ID, `maxAgeSeconds` between
1 and 604800, and `scannerConfig` equal to this pilot's complete `config.DEFAULTS`.
This pilot permits no allowlists, muted checks or fail-open scan settings.
The review policy is the existing explicit change policy described in
[dependency-changes.md](dependency-changes.md); required provenance is unavailable
in this version and cannot be satisfied by an archive's metadata.

```sh
pkgxray changes snapshot --project before-project --archives before-archives.json \
  --evidence vulnerability-snapshot.json --scan-policy scan-policy.json \
  --policy review-policy.json --key operator-private.pem --signer ci-review \
  --output before-observations.json --format json
```

Repeat for the independently selected after project and its exact archives.
The private key must be a regular, unshared Ed25519 file with no group/world
permissions. Output creation is atomic and refuses an existing path. A failed
producer creates no output envelope; it never reports a partially signed success.

Only complete source/vulnerability scans are signed. The existing scanner skips
source when its vulnerability precheck finds a known vulnerability. That path
therefore refuses with `UPDATE_SNAPSHOT_SCAN_INCOMPLETE`, rather than signing an
empty source report as clean. Partial/unsupported behavior similarly fails closed.
Complete scans with findings can be signed as observations; the comparison policy
can then BLOCK the introduced facts. A signature does not mean the scan allowed
the package. Supporting signed partial observations is future work.

## Verify and compare

Provision public-key trust independently; never load trust from an envelope or
accept a PR-controlled key store. Example structure, with real times and key
material supplied by the operator:

```json
{
  "schemaVersion": 1,
  "issuedAt": "<current trust issuance>",
  "validUntil": "<trust expiry>",
  "signers": {
    "ci-review": {
      "status": "active",
      "purposes": ["dependency-review"],
      "issuedAt": "<key validity start>",
      "validUntil": "<key expiry>",
      "publicKey": "<Ed25519 SPKI PEM>"
    }
  },
  "revokedSnapshots": []
}
```

```sh
pkgxray changes --before before-observations.json --after after-observations.json \
  --before-project before-project --after-project after-project \
  --scan-policy scan-policy.json --trust review-trust.json \
  --policy review-policy.json --format json
```

All authenticated flags are required together. Failure never falls back to raw
advisory JSON. Exit 0 is a comparison policy pass, 2 a policy block, and 3 missing,
invalid, incomplete or review evidence. `installationApproved` always stays false.
The verifier checks Ed25519 signature and purpose, current local trust and key
validity/revocation, current runtime and policy identities, exact project manifest
and lockfile byte digests, the full graph/artifact set, receipt hash presence and
the strict observation schema. It does not re-run scanning or acquire archives.
It trusts the authorized signer to attest actual scanner observations; a malicious
signer can fabricate a consistent proof and is outside this primitive's protection.

`snapshotSha256` is the canonical signed-payload identity, excluding the signature.
Use the exact ID printed by the producer in `revokedSnapshots`. It survives JSON
whitespace changes. Key rotation adds a new independently trusted public key with
the explicit purpose; old and new snapshots can compare while both keys remain
accepted. Revoking a key changes its status away from `active`. Expired or missing
trust fails closed. Offline verification knows only revocations already delivered
in its current local trust snapshot; it cannot discover an unseen revocation.

## What is stored and supported

The versioned envelope binds exact full project-input byte hashes, a reduced
dependency graph, every archive's SHA256/SRI/location, scanner BUILD_ID, canonical
scan/review policy hashes, local vulnerability-file hash, observation/expiry times
and genuine scanner analysis/evidence receipt hashes. Project files and policies
are rechecked for mutation before publishing or comparing observations.

Raw submitted source, snippets, script commands, free-form package metadata and
errors are excluded. Lifecycle commands and finding evidence have opaque SHA256
identities. `fileSha256` hashes the scanner's file path string, with a line number;
it is a path identity, not a file-content digest or human-readable citation.
Hashes are commitments and can be guessed for low-entropy strings; this is not a
confidentiality or anonymization guarantee. Dependency names, URLs and integrity
are necessary graph data, so use this local metadata according to project policy.

Maintainer history and provenance remain explicitly `unavailable`; package.json
cannot prove either. License support is deliberately limited to these literal
identifiers: MIT, ISC, Apache-2.0, BSD-2-Clause, BSD-3-Clause, 0BSD, Unlicense,
MPL-2.0, GPL-2.0-only, GPL-3.0-only, LGPL-2.1-only, LGPL-3.0-only, AGPL-3.0-only.
Other identifiers, arbitrary text and SPDX expressions are refused. This list is
pilot input support, not legal advice or a license-compatibility determination.

The graph scope stays npm lockfile v3 registry dependencies, including supported
direct/transitive/scoped/nested/dev layouts. Peer/optional/workspace/platform
inputs remain unsupported by change review, even where another bundle capability
supports required peers. The local CLI does not enforce a runner boundary; a
protected build still needs independently configured signed-bundle enforcement.

The frozen contracts, actual baseline/candidate matrix and reproduction commands
are in [authenticated-changes-v1](../validation/authenticated-changes-v1/README.md).
They use original inert fixtures, disposable keys and no real credentials.

Local disposable demo (including revoking the exact producer-reported ID):

```sh
node benchmark/authenticated-changes-v1/demo.js
```
