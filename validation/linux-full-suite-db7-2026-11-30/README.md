# Frozen final db7 Linux full-suite matrix

Source `2fbb7cec17bc9aeb21c784cc6699bc2efc013a73`, runtime BUILD `db7fc43abcd959090cdbd5673cad65a708840694159ed3d6cf2db4e4cccc3ef1`. All five selected cached Linux arm64 profiles ran the unchanged `node scripts/run-tests.js` once: 5 profiles passed, 0 failed. Actual totals are 9890 test invocations, 9760 passes, 0 failures and 130 skips. There were zero setup errors, retries, cancelled/unrun profiles or test/host timeouts.

| Node | npm | Tests | Passed | Failed | Skipped |
| --- | --- | ---: | ---: | ---: | ---: |
| v18.20.8 | 10.8.2 | 1978 | 1952 | 0 | 26 |
| v20.20.2 | 10.8.2 | 1978 | 1952 | 0 | 26 |
| v22.23.3 | 10.9.9 | 1978 | 1952 | 0 | 26 |
| v24.21.0 | 11.19.0 | 1978 | 1952 | 0 | 26 |
| v26.13.1 | 11.20.0 | 1978 | 1952 | 0 | 26 |

Each profile retains 26 skips: five Python3/O_NOFOLLOW bounded-reader tests, nine unavailable canary-backend tests, five requested OS-sandbox tests, two macOS-only tests, one Windows-only test, two optional Sigstore fixtures, one registry-network opt-in and one documentation opt-in. These checks were not passed. The separately recorded Python supplement does not rewrite these counts or establish OS confinement.

All 1436 tracked files, source revision and BUILD matched before/after, with clean tracked/untracked Git state. The before-run source/helper freeze binds 54 trusted helper/test/product files to Git. The outer frozen source and container root were read-only; full tests used separate private writable standalone Git clones in executable tmpfs, without object hardlinks, alternates, hooks, fsmonitor or global/system Git configuration. UID 501 used a synthetic generic passwd entry. No network, pulls, downloads, image builds, credentials, extra capabilities or privilege elevation were allowed. The same 2 CPU/2 GiB/512 PID/1 GiB tmpfs limits were retained; observed cgroup and process limits are recorded. No core suppression was applied. Trusted inert offline fixture installs retained lifecycle-script disablement; loopback HTTP fixture servers were allowed. Owned containers were removed.

The new reviewed managed-stdin fixture and awaited MCP notification write are actual source changes. Earlier results remain immutable: the a49 fourteen installer failures, 65c Node20 EPIPE failure, 45a not-clean attempt with unknown discarded-core origin, separate old-fixture SIGABRT diagnostic, and scoped revised Node20 control/regressions. All 565 retained file hashes across six historical engineering epochs were reverified. Their results are not relabelled by this separately source-bound epoch.

The aggregate records exact versions/images/tool hashes, actual skips, log seals, source parity and bounds. Only metadata and hashes are public. No raw source/fixture payloads, private paths, external original corpus, labels, target installs, live Jev, accuracy/score update, publication, OS sandbox certification or complete-release approval is claimed.
