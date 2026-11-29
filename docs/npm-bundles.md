# Signed npm dependency bundles (experimental, CLI 1.5)

Prepare approved dependency archives online, then move the signed bundle to a
configured offline builder. No required account, hosted scanner, subscription or
registry proxy. This feature proves approved input bytes under a configured
policy; it does not prove that packages are harmless.

```
pkgxray bundle --help
pkgxray bundle prepare /project --bundle /export/project-bundle --policy /operator/policy.json --evidence /operator/evidence.json --key /operator/private.pem --signer builder-2026 --audit /operator/prepare.jsonl
pkgxray bundle verify /project --bundle /export/project-bundle --policy /operator/policy.json --trust /operator/trust.json --audit /operator/verify.jsonl
pkgxray bundle install /project --bundle /export/project-bundle --policy /operator/policy.json --trust /operator/trust.json --audit /operator/install.jsonl
pkgxray bundle build /project --bundle /export/project-bundle --policy /operator/policy.json --trust /operator/trust.json --runner-config /operator/runner.json --audit /operator/build.jsonl
```

Omit project-dir to use the current directory. The standalone
`node /path/to/pkgxray/bin/bundle.js` route uses the same implementation.
Help performs no acquisition or installation. Unknown/duplicate options refuse.
Exit 0 means completed; exit 3 means refused. A refused install preserves the
previous node_modules directory. Ordinary `pkgxray install` is a separate legacy
workflow; the protected bundle builder must invoke the fixed bundle build path.

## Trust and required evidence

A local approving operator generates an Ed25519 key. For example:

```
openssl genpkey -algorithm ED25519 -out /operator/private.pem
chmod 600 /operator/private.pem
openssl pkey -in /operator/private.pem -pubout -out /operator/public.pem
```

Private keys belong only on the preparation side. Builders obtain authorized
public keys **independently**, through protected configuration, not from the
bundle. Anyone holding an authorized private key can assert approvals; protect
that key and control the signer list.

Policy schema 1 contains:

- `version`, `issuedAt`, `validUntil`: operator policy identity and freshness.
- `allowedRegistries`: explicit HTTPS origins for lockfile artifact acquisition.
- `scannerBuilds`: accepted exact scanner build hashes. A builder must also run
  the same build as the signed receipts. Obtain an installed build identity with
  `node -p 'require("/path/to/pkgxray/src/artifact").BUILD_ID'`.
- `deniedNames`, `revokedArtifacts`: denied names and revoked archive SHA256s.
- `approvalMaxAgeSeconds`: positive integer limiting receipt age.
- `scannerConfig`: the complete trusted scanner configuration used for scanning,
  normally derived from `/path/to/pkgxray/src/config` defaults and reviewed by
  the operator. Source and vulnerability checks must complete.

Required local vulnerability evidence has schema version 1, `issuedAt`,
`validUntil` and a `packages` map keyed by exact `name@version`. Each entry has
its own freshness interval and a `vulnerabilities` array in the scanner's advisory
format. Populate it from an independently trustworthy feed. An empty synthetic
fixture snapshot is not a claim of public advisory coverage. Missing, stale or
incomplete required evidence refuses preparation.

Trust schema 1 contains `issuedAt`, `validUntil`, `revokedBundles` and `signers`.
Each signer ID maps to `{status:"active", issuedAt, validUntil, publicKey}` where
publicKey is the authorized Ed25519 SPKI PEM. Revoke a key by changing status;
rotate by independently distributing a new authorized public key and signer ID.
Artifact revocations use policy `revokedArtifacts`. Bundle revocations use the
receipt's canonical signed-payload `bundleSha256`, independent of JSON
formatting/signature encoding. `bundleFileSha256` records exact manifest bytes.

An offline verifier cannot discover a revocation it has not received. Required
local trust/policy snapshots must be present and unexpired, including immediately
before promotion. Clock integrity, refresh, snapshot rollback prevention and feed
quality are operator responsibilities. Updating scanner code requires fresh
approvals/bundles and independently accepted build identities.

## Supported inputs and npm ranges

npm lockfile v3, ordinary registry dependencies, POSIX install and at most 1000
locked packages. The strict npm node-semver 7.8.5 parser supports carets, tildes,
x-ranges, comparisons, unions, hyphens and explicit prereleases. Declarations are
bounded to 4096 bytes; npm's default prerelease exclusion applies.

A range only validates the exact nearest version already in the lockfile.
Preparation never selects a newer version or queries a range for resolution.
Every supported direct/dev/transitive archive is verified and scanned, including
when shared caches exist. Project/lock bytes and archive dependency declarations
remain bound exactly. Tags, aliases, Git/file/link sources, workspaces, peers,
bundled packages, optional/platform-specific trees and lifecycle-dependent native
builds are unsupported. Unsupported inputs fail closed.

## Offline install and protected build

The bundle contains a signed manifest and content-addressed archives. Verification
checks the independent signer store, current local policy, validity, expected
project/lock inputs, complete supported dependency set, approval receipts and all
archive bytes. npm runs in a clean private stage with `--offline --ignore-scripts`
and a fresh cache; no unverified shared cache or plain npm fallback is used.
Installed file inventory must match approved archives before safe promotion.
Audit records identify the input/bundle and artifact digests with reason codes.
Raw submitted excerpts, API keys and model output are excluded from signed
metadata and authorization logs. Archives necessarily contain package source.

The CLI alone does not revoke a host's network permissions. A protected runner
must provision a trusted fixed entrypoint/image, read-only scanner/operator
configuration, a clean writable work directory, no credentials on the builder,
and network isolation for both install and build. `runner.json` schema 1 supplies
`buildArgs`, an independently configured fixed Node script/arguments with an
absolute first path. The bundle does not choose the build program.

The recorded pilot uses one disposable Linux arm64 Node22/npm10 runner, no
network during verification/install/build, no effective capabilities and no new
privileges. The configured build always requires the bundle and ignores writable
scenario choices. This is not host-wide enforcement, a production runner rollout
or Socket parity. Protect the operator configuration and deployment boundary.

## Optional Jev advice

Only preparation can opt in with `--jev-review yes`. One locally redacted excerpt
is sent per bounded request to the pinned Jev classifier. Redaction is best effort;
inspect local evidence before opting in. Advice and scanner-grounded file/line
references are rendered separately from authorization. Unavailable, timeout,
malformed or unsupported responses cannot approve, block, sign or be required for
an install. A quiet optional canary never grants approval either.

## Reproduce the pilot

The source repository contains inert fixture registries, fixed protected runner
commands, frozen acceptance matrices, negative controls and full baseline/candidate
results under `ci/npm-bundle-v1`, `ci/npm-bundle-v2` and `validation`. These test
assets are not included in the npm runtime archive. Use the source checkout and
the reproduction guide there. No real credentials or live malware are used in
those acceptance tests. Existing optional platform/backend tests have separately
reported skips. Jev's incremental explanation usefulness remains unproven.
