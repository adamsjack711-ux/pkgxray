# Linux Python-enabled bounded-reader supplement

All **five selected security reader tests passed**, with zero selected failures, skips, errors or not-run tests, against frozen source `8453a4da5988bc9c2d15bd79e0dab27e7db8a45c`, runtime build `ae7d915cec2738e4aeadd0ed1570cb207bef03aa9e5994394774964d8ce3c678`. This is one additional Linux arm64 profile: **Node v18.20.8, Python 3.11.16, Debian 13 (trixie), glibc 2.41**. The actual Python POSIX/O_NOFOLLOW probe passed (`O_NOFOLLOW = 32768`).

The unchanged tests in `test/external-corpus.test.js` exercised:

- controlled single-TGZ output from a bounded ZIP reader;
- traversal, links, duplicate tarballs and destination-replacement rejection;
- one derived package subtree with non-executable output files;
- ambiguous roots and existing-destination preservation;
- duplicate, case-collision, traversal and link rejection before materialization.

The prospective command was `node --test --test-name-pattern='^(bounded ZIP reader|derived-tree reader)' test/external-corpus.test.js`. Its native report contains nine discovered tests, **five passes and four name-filtered skips**. Those four unrelated file tests were explicitly outside this supplement's selection; they are not additional missing-infrastructure security skips. There were zero cancellations, timeouts, todos, setup failures or retries. No test or product runtime was edited.

The [earlier five-profile full suite](../linux-full-suite-ae7-2026-11-30/README.md) remains unchanged: each original run retains its actual 26 skips, including five reader tests without Python. This new profile supplies actual execution of those five unchanged controls with Python available. It does not rerun that full suite, retroactively change its results, or establish the same result on every earlier Debian 12/Node pairing.

## Offline tooling and source integrity

Read-only dependency inventory found that the exact cached official Python image already supplied the required C++ runtime libraries. A new offline derived image copied **only the genuine Node18 binary** from its exact cached official Node image. The copied Node SHA-256 matched before and after; Python, libpython, zipfile and the existing C++ library hashes remained unchanged. No shared library, package or dependency was downloaded or installed. The old cached images were not changed. Actual Node/Python execution and resolved library dependencies were checked before the tests. Version and content hashes do not add publisher authentication.

The frozen checkout remained Git-clean before and after, with exact source/build identity and byte parity for all **1376 tracked files**. The tracked manifest SHA-256 is `e031af51fc2d14666886324ece685b27d929185d0633aab9c14f9d782e67045e`. Source and container root were read-only; only private temporary fixtures and evidence output were writable. The unprivileged run used a minimal environment, `--pull=never`, `--network=none`, dropped capabilities and no-new-privileges. Limits were one CPU, 512 MiB memory, 64 PIDs, 128 MiB private executable tmpfs, a 90-second host deadline, 60-second child deadline, 4 MiB capped pipes and bounded cleanup. Direct-child closure and container removal were confirmed.

Only repository-owned inert ZIP fixtures were generated and read. No original corpus, private case payloads or labels were mounted or read; no target program, compiler, installation, external request or live Jev was involved. This tests five bounded-reader regressions and does not establish empirical detection accuracy, a universal confinement guarantee, maturity points or release approval.

[Aggregate](aggregate.json) records exact image IDs, fixed Linux tool hashes, counts, source parity, log hashes and private evidence seals. [Manifest](manifest.json) binds this public metadata. All **61 private evidence files** remain private; no private paths, raw fixture/source payloads, labels or per-case identities are published. The checkpoint is based on later metadata revision `35547306906b2828305d0e56c49d57ccce667c81`; the actual tested runtime remains frozen 8453/build ae7. No package, release or score was changed.
