# Frozen 65c Linux full-suite checkpoint

Source `0fd79953b768d51320ffe11d093fcaee82a19373`, runtime BUILD `65c64e2a72028368a6146e563840d717d4225a61f12093ff316eae24bf3b8d01`. All five selected cached Linux arm64 profiles ran the unchanged `node scripts/run-tests.js` once. 4 passed and 1 failed; zero setup errors, retries, timeouts, cancelled or unrun profiles.

| Node | npm | Tests | Passed | Failed | Skipped |
| --- | --- | ---: | ---: | ---: | ---: |
| v18.20.8 | 10.8.2 | 1977 | 1951 | 0 | 26 |
| v20.20.2 | 10.8.2 | 1977 | 1950 | 1 | 26 |
| v22.23.3 | 10.9.9 | 1977 | 1951 | 0 | 26 |
| v24.21.0 | 11.19.0 | 1977 | 1951 | 0 | 26 |
| v26.13.1 | 11.20.0 | 1977 | 1951 | 0 | 26 |

The Node20 failure is `stdio: early exit rejects with the stderr excerpt`: an asynchronous stdin `EPIPE` escaped the MCP transport notification write. It is retained as an actual failure. A later fix requires separate source-bound evidence; passing other profiles does not relabel this result.

Each profile retained 26 actual skips: five Python3/O_NOFOLLOW bounded-reader tests, nine unavailable canary backend tests, five requested OS sandbox tests, two macOS-only tests, one Windows-only test, two optional Sigstore fixtures, one registry-network opt-in test, and one documentation opt-in test. Skips are not passed checks or evidence of OS confinement. The separate Python supplement does not alter these historical counts.

All 1417 tracked files, exact Git revision and BUILD matched before and after every run. The outer frozen standalone source input and container root were read-only. Each full runner used a private writable genuine Git clone in executable tmpfs, with no alternates, hardlinked Git objects, hooks, fsmonitor, global/system Git configuration or credentials. Containers used UID501 with a synthetic generic passwd entry, no network, cached images only, dropped capabilities, no new privileges and bounded resources/outputs/deadlines; owned containers were removed. Trusted offline inert fixture installation regressions ran with lifecycle scripts disabled, and trusted loopback HTTP fixtures were allowed.

The aggregate records exact Node/npm/Git/tool/image identities, all counts and skip families, source parity, log hashes, mechanical archive/harness preflight and reverified historical seals. All 216 a49 and 107 ae7 retained evidence file hashes still match their immutable manifests, including the old fourteen installer failures.

Only metadata and hashes are public. Raw logs, source payloads and private paths remain private; no external original corpus, labels, target installation, live Jev, accuracy/score update, publication or full-release/sandbox certification is claimed.
