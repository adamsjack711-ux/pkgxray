# Current-source legacy preservation proof

Tested product commit: `583a28957fe21c0c9b413104acbad154492b427f`.
Core BUILD_ID: `c457e603a558e40cc3498e65d35fdb4f1b8d4869dd91756f8872e7c2b5391238`.
All original frozen84 legacy and30 required-peer cases passed three fresh repeats:
**342/342, zero skips and zero unsupported cases**. This is one managed Linux
fixture runner, with inert packages only. Concurrent runs are functional proof,
not a release performance workload or an independent accuracy population.

Independent checks, each bound to the exact six raw report SHA256s:

| Check | Actual |
| --- | --- |
| Original legacy audit/filesystem/network checker | 252/252 |
| Original peer archive/audit/filesystem/network checker | 90/90 |
| Full archive/installed-file recheck | 342/342 |
| Positive installed trees | 66/66 |
| Previous installation sentinels | 276/276 |
| Archive hashes / regular files read | 204 /1092 |
| Immutable operator boundary | 342/342 |
| Native-volume operations / before-after alias observations | 525 /2100 |
| Actual raw chmod denials (including ARM64 fchmodat) | 8376 |

The hardened infrastructure stages operator copies outside writable work and
uses native Docker volumes, root-owned0444 public documents and two readonly
aliases. Actual unprivileged probes retain UID/mode/status/mountinfo, W_OK,
write-open refusal, raw chmod denial traces and before/after public hashes.
Private key bytes or hashes are excluded from this proof. Only preparation
receives the fixture key; offline native volumes omit it. Exact volumes were
removed and their absence independently checked against the live Docker daemon.

The old host-backed overlapping-bind results remain unchanged under their
original labels, but are **provisional and excluded**. On this virtiofs host the
old `/work/operator` alias was writable despite readonly `/operator`. Their
functional passes cannot establish the required boundary. The quarantine
manifest is `../v2-optionals-integration/PROVISIONAL-WRITABLE-ALIAS.json`.

Fresh six-metric records are under `../v2-optionals-release`. They report approved
cases138/138, expected audit reasons321/321, unauthorized installs/builds0/183,
offline INET attempts0/183, lifecycle executions0/321, mandatory hosted calls0/183.
Explicit readiness assessment returns **6/34, ready:false, exit3**. Independent
labels/users, broad platform compatibility and Socket comparison remain unproven.
The current1.x `--for-release` shortcut remains explicitly not applicable; its
output is retained separately as `for-release-1x.log`.

## Reproduction

Use new unique labels, the prepared local `pkgxray-bundle-pilot:local` image and
the source checkout. For N=1,2,3:

```sh
python3 ci/npm-optional-contract-v1/legacy-run.py --suite legacy --label NEW-N-legacy --source 583a28957fe21c0c9b413104acbad154492b427f
python3 ci/npm-optional-contract-v1/legacy-run.py --suite peers --label NEW-N-peers --source 583a28957fe21c0c9b413104acbad154492b427f
```

Run original `ci/npm-bundle-v1/recheck-results.py` and
`ci/npm-bundle-compat-v1/recheck.py`, the standalone
`ci/npm-bundle-v1/recheck-artifacts-v2.py`, and
`ci/npm-optional-contract-v1/legacy-recheck-boundary.py` against those exact raw
reports. Save them as `legacy-independent.json`, `peers-independent.json`,
`artifact-independent.json`, `boundary-independent.json` in a new check directory.
Compiler invocation used for these retained runs:

```sh
node scripts/collect-v2-bundle-evidence.mjs v2-optionals-hardened-candidate validation/v2-optionals-hardened-integration validation/v2-optionals-release
node scripts/v2-readiness.mjs validation/v2-optionals-release/evidence.json
```

The compiler refuses missing/stale/duplicate boundary bindings and provisional
raw reports, even with an all-true summary. Original workRoots, scanner snapshots, approved archives, full installed trees, sentinel files and
traces remain in the local cache paths identified by each raw report. The proof
depends on that retained fixture state and trusted Docker host; it is not a hosted
workflow, extra native OS evidence, package-harmlessness proof or Socket parity.
