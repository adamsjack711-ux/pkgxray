# Frozen workflow-reader Linux full-suite checkpoint

The unchanged full test runner completed all **five selected Linux arm64 runtime profiles: three passed and two failed**. This checkpoint tests source `a6e44e0ffe27aa7a90c2fcf0d48d695849a141f2`, runtime build `a49f6b98f75aa31613c8fb8779571fef22ab52dc771fda22f23b53b1c0f0b024`, using `node scripts/run-tests.js`. It is unpublished 1.6.0 engineering evidence.

| Node | npm | Git | Total | Pass | Fail | Skip | Exit |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: |
| v18.20.8 | 10.8.2 | 2.39.5 | 1932 | 1899 | 7 | 26 | 1 |
| v20.20.2 | 10.8.2 | 2.39.5 | 1932 | 1899 | 7 | 26 | 1 |
| v22.23.3 | 10.9.9 | 2.39.5 | 1932 | 1906 | 0 | 26 | 0 |
| v24.21.0 | 11.19.0 | 2.39.5 | 1932 | 1906 | 0 | 26 | 0 |
| v26.13.1 | 11.20.0 | 2.39.5 | 1932 | 1906 | 0 | 26 | 0 |

All profiles used Debian GNU/Linux 12 (bookworm) and genuine Git. The final denominator is five results, zero setup failures and zero not run. Across repeated fixtures there were **9660 test invocations, 9516 passes, 14 failures and 130 skips**, with zero cancellations, timeouts or todos. These repeated engineering controls are not independent malware observations.

All 14 failures are genuine installation-regression failures: seven tests in each npm 10.8.2 profile encounter local file-spec punctuation handling in trusted temporary fixture paths containing spaces, percent escapes and URL punctuation. The other three version pairings passed those tests. Lifecycle scripts remained disabled. A compatibility fix is ongoing separately; these frozen failures have not been patched, skipped or relabelled.

Each profile's 26 unchanged runner skips are explicit:

| Skip family | Per profile |
| --- | ---: |
| Missing Python 3 with O_NOFOLLOW for bounded ZIP/derived-tree readers | 5 |
| Required canary OS/network backend unavailable | 9 |
| Requested OS sandbox unavailable | 5 |
| macOS-only confinement checks | 2 |
| Windows-only rejection check | 1 |
| Optional historical Sigstore fixtures | 2 |
| Real-network registry proxy opt-in | 1 |
| Documentation smoke opt-in | 1 |

The missing Python and confinement infrastructure leave security-relevant coverage gaps. None of these skips is claimed as a pass or a sandbox certification.

## Source and execution boundaries

The final matrix ran unchanged tests in separate private, writable, standalone genuine Git clones inside ephemeral tmpfs. The outer frozen source mount and container root stayed read-only. Exact revision, runtime build and byte parity for all **1353 tracked files** were verified before and after every result; every checkout remained clean. Clones had no alternates or hardlinked object files, and Git hooks, fsmonitor and global/system configuration were disabled. These are not read-only-test-workspace full-suite results.

Each actual container used `--pull=never`, `--network=none`, a minimal credential-free environment, an unprivileged generic account, dropped capabilities and no-new-privileges. Limits were two CPUs, 2 GiB memory, 512 PIDs, 1 GiB private executable tmpfs, a 600-second host watchdog, the unchanged runner's 240-second bound, 16 MiB capped pipes and bounded cleanup. Docker-child closure and container removal were confirmed. Trusted offline repository fixture installs and loopback HTTP servers were included; no real audited target was installed or executed, no external/private corpus or labels were mounted, and no live Jev occurred. External networking was disabled.

## Earlier attempts and tooling provenance

Earlier attempts remain separate from the final five results. Initial minimal-environment Docker socket setup failed for all five selected profiles before tests started. A subsequent read-only-workspace epoch completed Node18 with 1934 tests: 1858 passed, 49 failed and 27 skipped; it could not support checkout-root temporary fixtures and genuine Git worktree metadata writes. Node20 started partially and was stopped, while Node22/24/26 were not run in that epoch. The first writable-clone epoch was stopped during Node18 because the chosen unprivileged account lacked a passwd entry; four profiles were not run. A read-only synthetic passwd overlay preserved image accounts and mapped a generic test account to its private home, without mounting host passwd or home data. No source or test checks were changed for these repairs.

Pinned official Node runtimes were combined offline with the existing cached genuine Debian Git preparation root. Only the official Node20 runtime was downloaded in this batch; no Git package was installed. Node24's existing exact cached image was resolved through a local alias without changing its bytes. Node26 uses the required libatomic bytes from its same official runtime; the cached copy dereferences the original symlink, and its SHA-256 matches exactly. Official Node/npm bytes, tool hashes, Dockerfile hashes, image IDs, log hashes and private receipt seals are in [aggregate.json](aggregate.json). Git-root layer prefixes matched every derived test image. The cached root has no OCI provenance labels; content IDs and byte hashes add no publisher-authentication claim. Metadata-helper syntax and library-realpath comparison diagnostics are retained separately and caused no full-suite reruns.

This metadata-only checkpoint is based on maintainer revision `958f578b8106d891511a53769ee6449483a2fc2d`. That later helper revision and any future installer fix were not the tested a6/a49 source and do not inherit these results. [manifest.json](manifest.json) binds this public aggregate and README to seals of the private evidence. The 216-file private evidence set remains private; no private paths, source payloads, labels or per-case identities are included here. Historical metadata and labels remain unchanged, maturity stays **7**, and this checkpoint makes no accuracy, universal platform, sandbox or full-release claim. No package or release was published.
