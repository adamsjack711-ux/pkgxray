# pkgxray status

## MCP maintenance candidate, 2026-12-14

- Branch `security/1.5.4-mcp-triage-opt-in` is based on `404f180cd` (`origin/chore/1.5.3-bookkeeping`, which already merged the current `origin/main` at `5399ca35f`). This branch prepares a supported 1.x maintenance fix; it is not published or deployed. The package and Registry descriptor still identify the last published `1.5.3` while the candidate is reviewed.
- The exact npm `pkgxray@1.5.3` tarball was fetched from the local npm cache and its SHA-1 matched registry metadata (`e8ab8b8b731e68f9070245e7cbe7e0c6f9b0ba26`). An isolated, offline MCP fixture confirmed the shipped local server advertises policy-writing triage by default and can replace a stored BLOCK with ALLOW. The detailed reproduction is retained outside the public checkout.
- The maintenance candidate hides and denies that MCP tool unless the operator starts the server with `PKGXRAY_MCP_TRIAGE_WRITE=1`. The same fixture now receives JSON-RPC `-32602` and preserves the existing BLOCK; the explicit opt-in path still works. Both entrypoints in a fresh packed archive pass the packed-runtime smoke, including direct-call denial.
- Focused MCP tests passed 20/20, the MCP security file passed 23/23, the cancellation reproduction passed, lint passed, docs smoke passed 10 with one skip, and the full local suite passed 1,286 with five skips and zero failures under the required macOS sandbox/loopback permissions. The release version bump, review, publication, registry/hosted coordination and live smoke are pending. No push or publication occurred.

npm, hosted MCP and the MCP Registry **1.5.3 are published and verified** ([publication evidence](validation/release-1.5.3-2026-11-30/publication.json)). Source is pushed to `release/1.5.3`; no new Git tag or GitHub Release was created. The missing 1.4.0 tag/release has also been backfilled. The immediate priority is a clear first run and
feedback from 5–10 human users before another feature announcement.

## Current work

- Replace the obsolete Express SAFE demo with real 1.5.1 SAFE/BLOCK receipts.
- Explain Express’s computed view-engine load and Chalk’s flow-analysis gaps.
  Coverage holds remain enforced; there is no package-name allowlist.
- Published 100-package snapshot: 11 SAFE, 87 REVIEW, 2 BLOCK, zero errors;
  the historical ranking and missing artifact identities are disclosed. See [first-run results](docs/first-run.md).
- 1.4.0 release points to `132be5c`, whose 82 packaged files match npm byte for byte.
- Lead with agent install safety and no-key MCP setup. Keep optional hosted Jev
  in the integration docs with upload boundaries and affiliation disclosure.

## Shipped in this pass

- [PR #119](https://github.com/adamsjack711-ux/pkgxray/pull/119) merged the first-run,
  documentation and Action changes. The corrected website is deployed.
- The real GitHub Action is available as `adamsjack711-ux/pkgxray@v1`; CI smoke
  passed on Linux, macOS and Windows. The [Marketplace listing](https://github.com/marketplace/actions/pkgxray-package-security) is published.
- Discussions is enabled, five contributor issues are open, the profile README
  is updated, and the existing profile pin was verified.
- The [awesome-security PR](https://github.com/sbilly/awesome-security/pull/872)
  and [remote MCP PR](https://github.com/punkpeye/awesome-remote-mcp-servers/pull/6463)
  are open. Other directory requirements are in [submission status](docs/promotion/submission-status.md).

## Open launch gates

- Observe 5–10 real users connecting MCP and handling SAFE, REVIEW and BLOCK.
  Record setup friction, misunderstood findings, and whether they return.
  [Feedback form](.github/ISSUE_TEMPLATE/usability.yml).
- Resolve or clearly explain common-package holds before broad promotion.
- Record actual directory submissions and approval URLs; no listing is assumed.
- Measure active MCP installations per week with an explicit privacy design.
  Current request logs cannot establish unique clients. npm’s public download
  totals cannot reliably exclude our CI; do not present them as organic usage.

[Launch work](docs/adoption.md) · [Historical 1.3 evidence](docs/history/release-readiness-1.3.md).

Website and hosted MCP deployed 2026-11-29: [exact revisions, live verification and reproduction](validation/deployment-2026-11-29/README.md). Hosted scanner and suggested CLI are 1.5.0; the Registry listing was subsequently published and verified at 1.5.0 ([receipt](validation/registry-1.5.0-2026-11-29/README.md)).

The [1.5.1 release workflow](https://github.com/adamsjack711-ux/pkgxray/actions/runs/46283560874) passed archive validation, transfer verification, npm publication and downloaded-byte verification. Fresh published scans returned ms SAFE and Express/Chalk REVIEW; the Express summary now names its computed module load. The inert credential fixture returned BLOCK.

Current website deployment: `a67cdce5.pkgxray.pages.dev`, with 1.5.1 install commands and new versioned scan receipts. [Publication receipt](validation/first-run-2026-11-29/publication.json) records registry integrity, 141 archive files matching the release tag, source parity and the verified production page.

1.5.2 ships the modular detection engine. npm signatures and Sigstore provenance verified; all 165 archive files match signed tag v1.5.2. Hosted MCP health, initialization and the suggested CLI report 1.5.2. [Publication verification](validation/release-1.5.2-2026-11-29/publication.json).
