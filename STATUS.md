# pkgxray status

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
