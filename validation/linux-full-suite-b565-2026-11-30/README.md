# Linux B565 full-suite checkpoint

All five selected Linux arm64 profiles passed once on source `2ffa98e836e865696177bfffd2e6d71656e29df0`, runtime `b565af95942a94b794f9222c062ae786763b5f44a6c9e590b1302ca79186b52c`.

| Profile | Actual Node | Actual npm | Tests | Passed | Failed | Skipped |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| 18 | v18.20.8 | 10.8.2 | 2,041 | 2,015 | 0 | 26 |
| 20 | v20.20.2 | 10.8.2 | 2,041 | 2,015 | 0 | 26 |
| 22 | v22.23.3 | 10.9.9 | 2,041 | 2,015 | 0 | 26 |
| 24 | v24.21.0 | 11.19.0 | 2,041 | 2,015 | 0 | 26 |
| 26 | v26.13.1 | 11.20.0 | 2,041 | 2,015 | 0 | 26 |

Totals: 10,205 repeated test invocations, 10,075 passed, zero failed and 130 skipped. No setup errors, runner errors, timeouts, cancellations, retries or selected profiles not run occurred.

Each profile's 26 skips remain explicit: 5 unavailable Python 3/O_NOFOLLOW reader checks, 9 unavailable canary-backend checks, 5 requested-OS-sandbox checks, 2 macOS-only checks, 1 Windows-only check, 2 optional Sigstore fixtures, 1 registry-network opt-in and 1 documentation opt-in. None is counted as passed. The separate [Python supplement](../linux-python-readers-supplement-b565-2026-11-30/README.md) does not relabel these skips.

All 1,518 tracked source files and the 56-file trusted helper closure matched Git before testing and remained unchanged after all stages. Every profile preserved clean source/runtime identities and tracked-file parity before/after, with confirmed container cleanup. The Linux procfs descendant-teardown regression passed in each profile and reported the descendant and owned group absent; no known-zombie fallback was used.

Outer source and container root were read-only. Unchanged tests ran in private writable standalone genuine Git clones in executable tmpfs, UID 501, 2 CPU/2 GiB/512 PIDs, cached images, network none, dropped capabilities and no new privileges. Core limits were observed without suppression. Trusted inert offline ignore-scripts installation regressions and local loopback fixture servers were included. No original corpus, labels, audited target programs, compiler or live model was used.

The [previous procfs epoch](../linux-full-suite-0e7-procfix-2026-11-30/README.md) and all prior failures/STOP history remain historical observations. Its 115 private file hashes were reverified unchanged. This new runtime/source epoch does not relabel earlier results. See also the [same-archive retained matrix](../linux-retained-b565-2026-11-30/README.md).

Only aggregate metadata and private evidence hash seals are public. This checkpoint makes no accuracy, independent-family, universal confinement or full release claim. Existing maturity remains 7; scores are unchanged. No publication occurred.
