# Linux full-suite procfs portability checkpoint

All five selected profiles passed once on frozen source `dd02da46e1dd06bb9c20af1985e23cceec449af7`, runtime `0e7ac66419aaef0950e3290244c5ba3aaaf20a480c947e45055ebdbc313c6346`.

| Profile | Actual Node | Actual npm | Tests | Passed | Failed | Skipped |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| 18 | v18.20.8 | 10.8.2 | 2,007 | 1,981 | 0 | 26 |
| 20 | v20.20.2 | 10.8.2 | 2,007 | 1,981 | 0 | 26 |
| 22 | v22.23.3 | 10.9.9 | 2,007 | 1,981 | 0 | 26 |
| 24 | v24.21.0 | 11.19.0 | 2,007 | 1,981 | 0 | 26 |
| 26 | v26.13.1 | 11.20.0 | 2,007 | 1,981 | 0 | 26 |

Totals: 10,035 repeated test invocations, 9,905 passed, zero failed and 130 skipped. There were no setup errors, runner errors, timeouts, cancellations, retries or selected profiles not run.

The reviewed test portability fix reads Linux `/proc` instead of requiring `/bin/ps`. Every actual profile passed the acknowledged-descendant teardown regression and reported the descendant and owned group absent. `/bin/ps` remained absent. The test's explicit known-zombie limitation was not used by any of these five profiles; this is no general host-reaping guarantee.

Each profile's 26 skips remain explicit: 5 unavailable Python 3/O_NOFOLLOW reader checks, 9 unavailable canary-backend checks, 5 requested-OS-sandbox checks, 2 macOS-only checks, 1 Windows-only check, 2 optional Sigstore fixtures, 1 registry-network opt-in and 1 documentation opt-in. None is counted as passed or as a sandbox certificate.

All 1,499 tracked source files and the 56-file trusted helper closure matched Git before testing. Each actual profile preserved exact source/runtime identities, tracked-file parity and clean tracked/untracked workspaces before/after. Outer source and container root were read-only; unchanged tests ran in a private writable genuine Git clone inside executable tmpfs, UID 501, 2 CPU/2 GiB/512 PIDs, cached images only, network none, dropped capabilities and no new privileges. Core limits were observed without suppression. Trusted inert offline ignore-scripts installation regressions and loopback fixture servers were included. No original corpus, labels, audited target programs, compiler, live model or publication was used.

The [prior 2912 full checkpoint](../linux-full-suite-0e7-2026-11-30/README.md) retains its two actual missing-ps failures, three selected profiles not run and STOP history. The earlier same-archive retained-three and Python-five results remain scoped to 2912; neither was rerun here. All 168 private files in those three epochs were hash-reverified unchanged. This new source/test epoch does not relabel any old result.

Exact versions, image/tool IDs, controls and raw-log seals are in aggregate.json. Raw evidence remains private. This is inert engineering validation, with no accuracy, new independent family, score, universal confinement or full release claim.
