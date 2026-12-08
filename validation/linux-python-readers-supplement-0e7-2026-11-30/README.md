# Selected Python reader supplement: runtime 0e7

All five selected bounded ZIP/derived-tree security regressions passed on frozen 2912/runtime 0e7 using the exact cached Python 3.11.16 image with actual POSIX O_NOFOLLOW support. The native file runner reported 9 tests: 5 passed and 4 filtered before running. Those four are not additional selected security skips.

All 1,490 tracked source files matched before/after and the source remained clean. The unprivileged read-only source/root profile used network none, 1 CPU, 512 MiB, 64 PIDs, private executable 128 MiB tmpfs, bounded execution/output and owned-container cleanup. No downloads, image builds, test changes, original corpus, labels, target execution or live model were used.

This separate supplement does not relabel the 26 skips in either earlier full profile. It makes no accuracy, benignity, score, independent-family, universal confinement or full release claim. aggregate.json records exact source/image/tool pins and counts; raw logs remain private.
