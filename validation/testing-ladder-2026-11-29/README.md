# Scanner testing ladder

The integrated candidate passed **1,413 tests, with five existing skips and zero
failures**. Repository lint and the 88-case calibration gate also passed.
[Recorded totals and log digests](summary.json) bind this run to source revision
`8e619ff4f643988f7f55877fb4170247a5fd6e4e` and the scanner build ID.

- [New surface fixtures](surface-fixtures.json): 30 expected verdicts matched;
  14 declared BLOCK targets blocked, 16 REVIEW holds, zero execution errors or
  installation-authority violations. Python uses raw evidence rather than wheel
  acquisition; Rust/Go positives exercise mocked advisories, text injection and
  integrity, rather than native malware semantics.
- npm adversarial baseline: 180 correlated synthetic cases; 33 BLOCK, 69 REVIEW,
  78 CLEAR. The existing baseline was retained with zero SAFE misses or false
  blocks in this corpus.
- Former npm holdout: 20 synthetic cases; ten REVIEW and ten CLEAR. The existing
  baseline was retained. These cases have been used in development and are no
  longer an independent holdout.
- [Integrated package smoke](packed-result.json): all eleven new runtime modules
  shipped; source and packed build IDs matched. Seven packed CLI cases matched
  expected verdicts/exit codes. Packed MCP registered the tool, redacted source,
  preserved REVIEW during Jev preview, and rejected live Jev when disabled.
- [Pinned cohort workflow](../surface-cohort-2026-11-29/README.md): four synthetic
  captures were planned, pinned and scanned; all four completed with REVIEW.
- [Registry cohorts](../testing-cohorts-2026-11-29/README.md): 100 npm packages
  and 25 Python wheels, with artifact identities and incomplete coverage retained.

The package smoke was repeated against the clean integrated revision after the
earlier harness correction. Its archive SHA-256 matched the prior recorded
candidate. The [earlier attempt and correction](../scanner-package-2026-11-29/README.md)
remain recorded; no scanner detector, threshold or expected verdict was tuned.

These are regression and execution checks, not a malware accuracy estimate.
REVIEW remains a hold rather than a confirmed detection. Synthetic fixtures were
authored with knowledge of the implementation. No target program or installation
ran; the package/cohort checks requested no live Jev upload. The separate
[live Jev evidence](../jev-surfaces-2026-11-29/README.md) and
[historical external-source gap](../external-static-2026-11-29/README.md) remain
part of the assessment. [Provisional scores](../scanner-maturity-2026-11-29/README.md)
are retained without an automatic increase for passing fixtures.

Commands:

```sh
npm test
npm run lint
npm run benchmark
node benchmark/surfaces/run.js --json
node benchmark/adversarial/run.js --check-baseline
node benchmark/adversarial/run.js --holdout --check-baseline
node scripts/validate-scanner-package.js --run --output new-packed-result.json
```

The fixture result predates the integrated smoke and binds its runner, fixture
builder, corpus and scanner build through separate hashes. Later integration
changed tooling, tests and evidence only; the scanner runtime build stayed equal.
Evidence commits themselves follow the clean revision tested above.
