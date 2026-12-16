# Final db7 Python reader supplement

Five selected unchanged bounded ZIP/derived-tree regressions passed on Linux arm64 against source `2fbb7cec17bc9aeb21c784cc6699bc2efc013a73`, BUILD `db7fc43abcd959090cdbd5673cad65a708840694159ed3d6cf2db4e4cccc3ef1`. Actual Python 3.11.16 provided POSIX `O_NOFOLLOW`; the extractor availability guard passed. The same cached Python/Node18 image was reused without assembly or downloads.

The native file runner reported nine tests: five passes and four unrelated tests filtered before execution. Selected tests had zero failures/skips. Those four exclusions are not additional security skips. The full matrix keeps its actual 26 skips per profile unchanged; this narrow supplement covers only the five selected Python-reader regressions.

All 1436 tracked files matched byte-for-byte before/after; revision and BUILD matched. Source and container root were read-only. The UID 501 container used private executable tmpfs, no network, dropped capabilities, no new privileges and bounded resources/deadlines/output; cleanup completed. Node/Python/C++ hashes bind cached tooling, without adding publisher authentication. No compiler, original corpus, labels, target program, install, live Jev, runtime edits or test weakening was involved.

Raw logs/source payloads and private paths remain private. This is neither independent accuracy evidence nor OS sandbox certification or complete-release approval. Previous source-bound results remain unchanged.
