# Your first scan

Start with `ms@2.1.3` for a small SAFE example and the inert credential-theft
fixture for BLOCK. Both [captured reports](../README.md#see-it-catch-credential-theft)
come from published 1.5.1 on 2026-11-29. Inspected package code was never executed.

## A REVIEW is a question to investigate

| Package | What the scanner cannot establish | What to inspect |
| --- | --- | --- |
| Express 4.21.0 | `lib/view.js` uses `require(mod).__express` | Express loads view engines by name; this is expected. Check which engine the application selects and scan that package separately. |
| Chalk 5.3.0 | Flow analysis cannot model some calls in `source/index.js` and `source/vendor/ansi-styles/index.js` | These implement terminal styling; inspect the cited calls. This scanner limitation does not identify credential theft. |
| React | Some flow semantics are unsupported | Use the file and snippet citations in JSON to inspect each gap. |
| Lodash | Large-file analysis can hit coverage or worker limits | Check the report for omitted files and timeouts; a partial scan cannot establish a clean result. |

Do not bypass a coverage hold solely because a package is popular. pkgxray does
not currently offer a generic proof that dynamic plugin loading is harmless.
CLI 1.5.1 cites the actual coverage reasons in its summary. Versions 1.3.0 through
1.5.0 used a misleading generic “missing or unparseable” summary for Express.
The coverage hold and verdict are unchanged. [Express receipt](../website/assets/evidence/express-4.21.0-1.5.1.json) · [Chalk receipt](../website/assets/evidence/chalk-5.3.0-1.5.1.json).

## 100-package first-run snapshot

The scan in `validation/first-run-2026-11-29/` runs the first 100 names from the
committed most-depended-upon list. That ranking was captured in 2019; this is a
named convenience cohort, **not today's top 100 by downloads**. Each name resolves
to its current npm version at scan time. The legacy runner recorded outcomes and
finding categories but did not save resolved archive identities, so this run
cannot support exact-artifact comparisons. The runner now retains identities for future runs. Failed scans stay in the denominator.

**11 SAFE · 87 REVIEW · 2 BLOCK · 0 errors**, out of 100 attempted scans.

[Every package and its reasons](../validation/first-run-2026-11-29/report.md) · [Raw JSONL](../validation/first-run-2026-11-29/results.jsonl).

No accuracy claim is made from this cohort. Advisory data and latest versions can change.

## Reproduce

```bash
node scripts/validate-at-scale.js --list src/data/top1000.txt \
  --limit 100 --concurrency 2 --timeout-ms 90000 \
  --out-dir validation/first-run-YYYY-MM-DD
```

For a reproducible individual receipt, use an exact package version and retain
`guard ... --format json`, including artifact hashes and coverage reasons.

## Two more REVIEW categories, with pinned receipts

These are fresh scans of exact versions, not reconstructed identities for the
historical 100-package run. Both commands inspect source as data and run no
package scripts. Registry metadata, GitHub metadata and OSV can change over time;
the saved receipts retain the observed findings and archive identities.

### An install hook needs inspection: core-js 3.39.0

The [core-js receipt](../validation/review-examples-2026-11-30/core-js-3.39.0.json)
reports `install-hook` at `package.json`: its `postinstall` command invokes
`require('./postinstall')`. Inspect `postinstall.js`, the code it calls, and the
conditions under which it runs before deciding whether to permit installation
scripts. A lifecycle hook is executable install-time behavior; its presence
alone does not establish credential theft or malware. Other findings and
coverage holds in the receipt still apply.

Archive SHA-256: `62b38ac8c1c70adfa235081c49b0a2b13424206174925a303400e0869e729ef4`.

```bash
node bin/audit.js guard npm:core-js@3.39.0 --receipt-only --format json
```

### Publisher concentration: @types/node 22.10.0

The [@types/node receipt](../validation/review-examples-2026-11-30/types-node-22.10.0.json)
reports `lonely-maintainer` at the synthetic `NPM_METADATA` location: the npm
metadata observed one publishing maintainer, `types`. This counts npm publishing
accounts, not everyone contributing to DefinitelyTyped; it does not mean the
project has one developer. Inspect publisher ownership, release/provenance
history and the project's review process. Decide whether that supply-chain
concentration fits your environment; popularity is not an exemption.

Archive SHA-256: `c12d2931a9099ecb33131635578e942246d72df914646e1a54ae0ec6bdff84e0`.
This is a governance signal, not a finding of malicious source behavior.

```bash
node bin/audit.js guard npm:@types/node@22.10.0 --receipt-only --format json
```

## Dated default cohort for future validation

The runner now defaults to a [frozen 250-package utility search cohort](../validation/cohorts/npm-utility-popularity-2026-11-30/README.md)
from the npm Registry's popularity-weighted search, observed on 2026-11-30 UTC.
Every entry pins an exact version before scanning. This is a selected utility
cohort, not a global or download ranking. Its archived source, manifest and
offline reproduction command are committed; no large validation run was made
for this change. The historical 100-package results above remain unchanged.
