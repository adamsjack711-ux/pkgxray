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
node scripts/validate-at-scale.js --limit 100 --concurrency 2 --timeout-ms 90000 \
  --out-dir validation/first-run-YYYY-MM-DD
```

For a reproducible individual receipt, use an exact package version and retain
`guard ... --format json`, including artifact hashes and coverage reasons.
