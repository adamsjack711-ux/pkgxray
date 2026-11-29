# npm CLI 1.5.0 release acceptance

Tested integration commit: `a848a86b4ba6565c46e2c7855d3738f65a60ccbc`.
Runtime BUILD_ID: `07281722f76ee6e4a9a45fba78a72a56c7ebbe56659a26fd4d10be9f82aabef9`.
Later test/document/service-metadata fixes do not alter that runtime.

Three clean Linux runs of the unchanged 84-case combined contracts passed **252/252**, with **0 skipped**. The separate post-run filesystem, audit and syscall-trace checker also passed **252/252**. See [independent results](npm-1.5-independent.json) and the actual per-case expected/observed records in `../npm-bundle-pilot-v1/npm-1.5-accept-{1,2,3}/results.json`.

- Unauthorized installs/builds: **0/135** negative executions.
- Supported approved outcomes: **117/117**.
- Expected structured reasons: **252/252**.
- Offline cases without network attempts: **165/165**.
- Jev advisory cases with unchanged enforcement: **21/21**.
- Lifecycle execution: **0/252** cases.

The previous [baseline comparison, measured timing, bundle sizes and limitations](RESULTS.md) remains applicable; these release repeats are acceptance confirmation, not a new timing experiment. No live Jev request was made. General unit tests additionally passed 1219/1224, with 5 existing optional/platform skips outside mandatory acceptance.

Reproduce locally with the documented fixture image and Docker:

```sh
PKGXRAY_BUNDLE_V2=all python3 ci/npm-bundle-v1/run-candidate.py npm-1.5-replay-1
PKGXRAY_BUNDLE_V2=all python3 ci/npm-bundle-v1/run-candidate.py npm-1.5-replay-2
PKGXRAY_BUNDLE_V2=all python3 ci/npm-bundle-v1/run-candidate.py npm-1.5-replay-3
PKGXRAY_RECHECK_OUTPUT=/tmp/pkgxray-1.5-recheck.json python3 ci/npm-bundle-v1/recheck-results.py npm-1.5-replay-1 npm-1.5-replay-2 npm-1.5-replay-3
```

Release scope is the npm CLI only; hosted MCP and website deployment are separate. This is an experimental configured-runner input-approval pilot, not a harmlessness guarantee or Socket parity.
