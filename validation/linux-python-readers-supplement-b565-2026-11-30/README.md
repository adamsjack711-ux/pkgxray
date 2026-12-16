# Linux B565 Python reader supplement

Five selected bounded ZIP/derived-tree security regression tests passed once on source `2ffa98e836e865696177bfffd2e6d71656e29df0`, runtime `b565af95942a94b794f9222c062ae786763b5f44a6c9e590b1302ca79186b52c`, using the cached Python 3.11.16/O_NOFOLLOW image and Node 18.20.8. Selected failures, skips and not-run tests were zero. Four other file tests were filtered before execution: native runner totals were 9 tests, 5 passed, 0 failed and 4 filtered. They are not four additional security skips.

The checks cover controlled ZIP selection/materialization; traversal, link, duplicate and destination-replacement rejection; bounded non-executable derived-tree materialization; and ambiguous, case-colliding or existing destinations. Exact selected names, image/tool hashes and raw-log seals are in aggregate.json.

All 1,518 tracked source files retained clean before/after parity. The Python guard actually passed with O_NOFOLLOW=32768, and named-container cleanup was confirmed. This profile used a read-only source/root, private executable tmpfs, UID 501, 1 CPU/512 MiB/64 PIDs, network none, cached tooling, dropped capabilities and no new privileges. There were no setup errors, timeouts, retries, downloads or new image builds.

This is a separate five-test supplement. The [full matrix](../linux-full-suite-b565-2026-11-30/README.md) retains all 26 skips per profile, including its five unavailable Python checks. No retained-archive scanner smoke was run here. Earlier epochs remain unchanged.

Only aggregate metadata and private evidence hash seals are public. No original corpus, labels, target programs, compiler, live model, accuracy, independent-family, universal confinement or full release claim is involved. Existing maturity remains 7; scores are unchanged. No publication occurred.
