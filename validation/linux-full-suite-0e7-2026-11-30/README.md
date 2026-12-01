# Partial Linux full-suite checkpoint: runtime 0e7

The unchanged five-profile matrix selected Node 18/20/22/24/26. Node 18 and Node 20 each completed 2,006 tests: 1,979 passed, 1 failed and 26 skipped. Node 22/24/26 were not run after a root-directed stop. This is not a successful full matrix.

The single failure in each completed profile was `sixth keyless Rust MCP timeout terminates an acknowledged long-lived descendant group`: `spawn /bin/ps ENOENT`. The cached images lack that newly required test tool. No test was skipped, weakened, retried or repaired in this frozen epoch. Node 20 had already started when STOP arrived and was allowed to finish; the remaining three selected profiles are explicitly not run.

The two actual profiles total 4,012 invocations: 3,958 passed, 2 failed, 52 skipped. Each profile's 26 skips comprise 5 unavailable Python 3/O_NOFOLLOW reader checks, 9 missing canary-backend checks, 5 requested-OS-sandbox checks, 2 macOS-only checks, 1 Windows-only check, 2 optional Sigstore fixtures, 1 registry-network opt-in and 1 documentation opt-in. None is counted as passed. The separate Python supplement passed its five selected reader tests without changing these historical skips.

Tests used frozen source/harness 2912 and runtime 0e7: all 1,490 tracked files matched before and after, with clean tracked/untracked workspaces. The outer source/container root were read-only; tests ran in private writable genuine Git clones inside executable tmpfs, UID 501, 2 CPU, 2 GiB, 512 PIDs, network none, cached images only, dropped capabilities and no new privileges. Trusted inert offline ignore-scripts installation fixtures and local loopback servers were included. No original corpus, labels, audited target programs or live model service was used.

The adjacent aggregate contains exact revisions, image/tool IDs, versions, counts and raw-log seals. Private evidence remains private. These are engineering observations, with no score, accuracy, new independent family, sandbox certificate or full release claim.
