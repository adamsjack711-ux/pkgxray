# Frozen installer-fix Linux full-suite checkpoint

All **five selected Linux arm64 runtime profiles passed** the unchanged full test runner at source `8453a4da5988bc9c2d15bd79e0dab27e7db8a45c`, runtime build `ae7d915cec2738e4aeadd0ed1570cb207bef03aa9e5994394774964d8ce3c678`. The actual command was `node scripts/run-tests.js`. This is unpublished 1.6.0 engineering evidence.

| Node | npm | Git | Total | Pass | Fail | Skip | Exit |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: |
| v18.20.8 | 10.8.2 | 2.39.5 | 1957 | 1931 | 0 | 26 | 0 |
| v20.20.2 | 10.8.2 | 2.39.5 | 1957 | 1931 | 0 | 26 | 0 |
| v22.23.3 | 10.9.9 | 2.39.5 | 1957 | 1931 | 0 | 26 | 0 |
| v24.21.0 | 11.19.0 | 2.39.5 | 1957 | 1931 | 0 | 26 | 0 |
| v26.13.1 | 11.20.0 | 2.39.5 | 1957 | 1931 | 0 | 26 | 0 |

Every profile used Debian GNU/Linux 12 (bookworm) and genuine Git. The denominator is **five selected profiles, five results, five passed, zero failed, zero errors or setup failures, zero retries and zero not run**. Across repeated fixtures: **9785 test invocations, 9655 passes, zero failures and 130 skips**. There were no cancellations, timeouts or todos. These are repeated inert engineering controls, not independent malware observations.

The real installer source change justified this separate complete matrix. The new source includes 25 additional tests per profile, covering the retained-archive harness, MCP units and installer negative controls. Both npm 10.8.2 pairings now pass the previously failing punctuation-path installation controls. The [earlier a49 checkpoint](../linux-full-suite-workflow-a49-2026-11-30/README.md) remains a distinct 1932-test matrix with 14 genuine failures: seven on each npm 10.8.2 pairing. Its private aggregate and manifest hashes were reverified unchanged. Old results have not been patched, skipped, erased or relabelled.

## Explicit skipped coverage

All profiles retained these same 26 unchanged runner skips:

| Skip family | Per profile |
| --- | ---: |
| Missing Python 3 with O_NOFOLLOW for bounded ZIP/derived-tree security I/O checks | 5 |
| Required canary OS/network backend unavailable | 9 |
| Requested OS sandbox unavailable | 5 |
| macOS-only confinement checks | 2 |
| Windows-only rejection check | 1 |
| Optional historical Sigstore fixtures | 2 |
| Real-network registry proxy opt-in | 1 |
| Documentation smoke opt-in | 1 |

The missing Python and confinement infrastructure leave security-relevant coverage gaps. These skips are not passed controls, and the matrix establishes no full sandbox certification.

## Source and execution boundaries

Before and after every profile, genuine Git revision and runtime build checks matched the exact source/build above, every checkout was clean, and byte parity for all **1376 tracked files** matched the frozen input. The tracked manifest SHA-256 is `e031af51fc2d14666886324ece685b27d929185d0633aab9c14f9d782e67045e`. Each test workspace was a separate private writable standalone clone in ephemeral tmpfs, with no alternates or hardlinked objects. The outer frozen source mount and container root were read-only. Hooks, fsmonitor and global/system Git configuration were disabled. These full-suite results do not claim read-only test workspaces.

Each actual container used `--pull=never`, `--network=none`, a minimal credential-free environment, an unprivileged generic account, dropped capabilities and no-new-privileges. Limits were two CPUs, 2 GiB memory, 512 PIDs, 1 GiB private executable tmpfs, a 600-second host watchdog, the unchanged runner's 240-second bound, 16 MiB capped pipes and bounded cleanup. Child closure and container removal were confirmed for all five profiles. A read-only generic passwd overlay preserved image accounts without mounting host account or home data.

Trusted inert offline installation-regression fixtures ran with npm lifecycle scripts disabled; local loopback HTTP fixture servers were allowed. No real audited target was installed or executed, no external/private corpus, source-case payloads or labels were mounted, and no live Jev occurred. External networking was disabled. No source or test checks were modified for this matrix.

## Cached tooling and evidence seals

All five exact cached test images were reused. There were **zero new runtime pulls, image builds or Git installs** in this epoch. Earlier pinned official Node/npm byte-hash proofs were reused only for those identical cached image IDs; current Node/Git tool hashes and genuine Git-root layer prefixes were verified again. Node26's required libatomic bytes still match its same official runtime exactly; the cached copy dereferences the original symlink. The cached Git root has no OCI provenance labels, and no additional image-publisher authentication is claimed.

[aggregate.json](aggregate.json) records exact runtime and base image IDs, fixed Linux tool paths and SHA-256 hashes, Dockerfile hashes, source parity, log hashes, skip counts and seals of the private evidence and prior epoch. [manifest.json](manifest.json) binds this README and aggregate. The **107-file private evidence set remains private**; no private paths, raw samples, source payloads, labels or per-case identities are included here.

This checkpoint remains bound to source 8453/build ae7 and does not transfer to later code changes. Historical evidence and labels remain unchanged, maturity stays **7**, and no accuracy, universal platform, full sandbox or full-release claim is made. No package or release was published.
