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

## Published artifact verification

Released merge: `45a14c0434b5354c56e27ef5c50987987ad598a1`, tag `v1.5.0`.
[Release workflow 46280761525](https://github.com/adamsjack711-ux/pkgxray/actions/runs/46280761525) passed validation, artifact transfer, provenance-enabled publication and required published-artifact verification. npm latest was independently checked as **1.5.0** on 2026-11-29.

Registry archive size: **513540 bytes**. SHA256:
`b6d2595f4b017059b4773edc50a66d0732123d71045b847e3f9ff6dca5f64314`.
Downloaded npm bytes match the workflow archive exactly. A clean temporary install with `--ignore-scripts` completed; `npm audit signatures` verified **1/1 registry signature and 1/1 provenance attestation**. The downloaded artifact passed the packed-runtime checker (version, bundle CLI help/ranges/missing-bundle refusal, Compose and both MCP entrypoints), and matched the tested runtime BUILD_ID above. No hosted service was deployed.

User CLI check:

```sh
npx --yes pkgxray@1.5.0 --version
npx --yes pkgxray@1.5.0 bundle --help
```

The optional live documentation smoke initially failed because it assumed the historical 1.2.1 SAFE excerpt was current output. Current 1.5.0 correctly returns REVIEW for Express’s computed template-engine import and incomplete source coverage. The documentation now states that observed result, and the live smoke requires exit 3 and the coverage reasons; the inert credential fixture still requires BLOCK/exit 2. No enforcement control or frozen acceptance expectation changed.
