# pkgxray status

npm and GitHub **1.5.0 are published**. The missing 1.4.0 tag/release has also been backfilled. The immediate priority is a clear first run and
feedback from 5–10 human users before another feature announcement.

## Current work

- Replace the obsolete Express SAFE demo with real 1.4.0 SAFE/BLOCK receipts.
- Explain Express’s computed view-engine load and Chalk’s flow-analysis gaps.
  Coverage holds remain enforced; there is no package-name allowlist.
- Published 100-package snapshot: 11 SAFE, 87 REVIEW, 2 BLOCK, zero errors;
  the historical ranking and missing artifact identities are disclosed. See [first-run results](docs/first-run.md).
- 1.4.0 release points to `132be5c`, whose 82 packaged files match npm byte for byte.
- Lead with agent install safety and no-key MCP setup. Keep optional hosted Jev
  in the integration docs with upload boundaries and affiliation disclosure.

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

Website and hosted MCP deployed 2026-11-29: [exact revisions, live verification and reproduction](validation/deployment-2026-11-29/README.md). Hosted scanner and suggested CLI are 1.5.0; the Registry listing remains independently at 1.3.0.
