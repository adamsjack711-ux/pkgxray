# Local bundle CLI and npm ranges

This unpublished increment adds the bundle workflow to the main CLI. Work stays
local; no account, hosted service, subscription or registry proxy is required.
The previous signed manifest, independent trust/policy and protected runner
remain in place. Jev is optional advisory and never authorizes an install.

From this worktree:

```
node bin/audit.js bundle --help
node bin/audit.js bundle prepare /absolute/project --bundle /absolute/export --policy /operator/policy.json --evidence /operator/evidence.json --key /operator/private.pem --signer operator-key --audit /operator/prepare.jsonl
node bin/audit.js bundle verify /absolute/project --bundle /absolute/export --policy /operator/policy.json --trust /operator/trust.json --audit /operator/verify.jsonl
node bin/audit.js bundle install /absolute/project --bundle /absolute/export --policy /operator/policy.json --trust /operator/trust.json --audit /operator/install.jsonl
node bin/audit.js bundle build /absolute/project --bundle /absolute/export --policy /operator/policy.json --trust /operator/trust.json --runner-config /operator/runner.json --audit /operator/build.jsonl
```

When packaged/installed as the CLI, `node bin/audit.js` is `pkgxray`. Nothing here
changes your globally installed command. The standalone `node bin/bundle.js`
route remains supported and calls the same implementation. Omit project-dir to
use the current directory. Help requires no files, keys, evidence or network.
Malformed and duplicate options fail before touching the project. Explicit
`--jev-review yes` and review grants are preparation-only options.

## Ranges validate the lock; they never resolve a new version

Examples: `^1.2.3`, `~1.2.3`, `1.x`, `>=1 <2`, `^1 || ^3`, `1.2.3 - 2.3.4`,
and explicit prerelease ranges. `*` is supported; blank declarations are not.
The strict npm node-semver 7.8.5 parser is vendored with its ISC license and a
SHA256 file inventory. Runtime dependency installation is still unnecessary.
Declarations are bounded to 4096 bytes; the existing 1000-locked-package budget remains. npm's default prerelease exclusion and
zero-major caret semantics apply; build metadata does not affect semver
precedence. Exact package identity and archive digests remain separately bound.

Every direct/dev/transitive edge must match the **nearest** locked package that
Node would resolve. A nearer incompatible package is refused even if another
ancestor satisfies the range. Manifest and lock root declarations must agree;
archive dependency declarations must still agree exactly with their lock entry.
A range does not permit changing the project/lock bytes, choosing a newer release,
querying a registry for a matching version, or substituting another archive.
Preparation downloads only the URLs already in the lock and verifies their bytes.

Lockfile v3 only. Peers, workspaces, aliases, dist-tags, Git/file/link sources,
bundled packages and optional/platform-specific dependency trees remain
unsupported. Lifecycle scripts remain disabled; builds needing them are outside
this pilot. Updated scanner code requires fresh approvals and bundles. The
[previous guide](../npm-bundle-v1/README.md) documents trust files, expiry, rotation,
revocation and the offline boundary. Offline verification cannot learn an unseen
revocation; independent local snapshots must be current under operator policy.

## Reproduce with inert fixtures

With the existing local `pkgxray-bundle-pilot:local` image:

```
PKGXRAY_BUNDLE_V2=all python3 ci/npm-bundle-v1/run-candidate.py replay-v2-1
PKGXRAY_BUNDLE_V2=all python3 ci/npm-bundle-v1/run-candidate.py replay-v2-2
PKGXRAY_BUNDLE_V2=all python3 ci/npm-bundle-v1/run-candidate.py replay-v2-3
PKGXRAY_RECHECK_OUTPUT=validation/npm-bundle-v2/replay-recheck.json python3 ci/npm-bundle-v1/recheck-results.py replay-v2-1 replay-v2-2 replay-v2-3
python3 ci/npm-bundle-v1/local-demo.py replay-v2-3 replay-v2-portable
```

Use fresh labels. To construct the local test image first, run
`python3 ci/npm-bundle-v1/demo.py replay-image-check`; it runs the original suite
as well. No image is pushed and no service is exposed publicly. Online preparation
runs on an internal fixture network; install/build use `--network none`, fresh
private staging/cache and a fixed protected command. The test runner records
filesystem outcomes, lifecycle/build markers, reason codes and exact registry
paths, not only exit codes. The original 59 cases and their contracts are retained;
25 additional cases were frozen before implementing this increment.
