# Frozen 65c Python reader supplement

Five selected unchanged bounded ZIP/derived-tree regression tests passed on Linux arm64 against source `0fd79953b768d51320ffe11d093fcaee82a19373`, BUILD `65c64e2a72028368a6146e563840d717d4225a61f12093ff316eae24bf3b8d01`. Python3.11.16 actually exposed POSIX `O_NOFOLLOW` and the runtime extractor guard passed. The cached Python/Node18 image was reused without assembly or downloads.

The native file runner reported nine tests: five passes and four unrelated tests filtered by the name pattern. Those four exclusions are not failed or skipped selected security tests. The full matrix retains its actual 26 skips per profile unchanged; this narrowly scoped supplement covers only the five selected Python-reader regressions.

All 1417 tracked files matched byte-for-byte before/after; revision and BUILD also matched. Source and container root were read-only; the unprivileged UID501 container used a private executable tmpfs, no network, dropped capabilities, no new privileges and bounded resources/deadlines/output. Cleanup completed. Node/Python/C++ hashes bind the cached tooling; no compiler, original corpus, labels, target program, install, live Jev, runtime edits or test weakening was involved.

Raw logs remain private. Hashes are integrity receipts, not publisher authentication, independent accuracy evidence, OS sandbox certification or full-release approval.
