# Frozen npm utility popularity cohort — 2026-11-30 UTC

This replaces the validation runner's default historical name-only cohort with
250 exact versions from npm Registry search. It is **not a global npm ranking**
and is not sorted by download totals. Selection is limited to `keywords:utility`,
using response order with popularity=1, quality=0 and maintenance=0.

Source and API documentation are recorded in `manifest.json`, along with the
observation timestamp, response SHA-256, reported match count and frozen
versions. `source.json` preserves the public response before any package scan.
Search order and versions can change on a later fetch; use the archived response
for exact ingestion reproduction. No package scan was run to create this cohort.

## Reproduce offline

```bash
node scripts/freeze-npm-ranking.js \
  --input validation/cohorts/npm-utility-popularity-2026-11-30/source.json \
  --observed-at 2026-11-30T03:10:53.245Z \
  --out-dir /tmp/pkgxray-cohort-replay
```

Compare the replay's manifest and package list with the committed files.
Offline ingestion tests use the two-entry `test/fixtures/npm-ranking.json`.

To make a new dated snapshot, use `--fetch --out-dir validation/cohorts/NEW-DATE`;
review its scope and manifest before scanning. Do not overwrite this capture.

## Optional scan (not run for this issue)

```bash
node scripts/validate-at-scale.js \
  --list validation/cohorts/npm-utility-popularity-2026-11-30/packages.txt \
  --cohort npm-utility-popularity-2026-11-30 --concurrency 2 \
  --out-dir validation/results/npm-utility-popularity-2026-11-30
```

The exact references in `packages.txt` are frozen before scans. The runner retains
resolved archive hashes, engine identity and coverage reasons. Those hashes are
not yet available for this unscanned cohort, and version pins alone do not prove
artifact integrity. Failed scans remain in the denominator.

The 2019 `src/data/top1000.txt` list and the historical first-run report remain
unchanged. Typosquat calibration still uses that separate historical list.
Neither cohort is a source of benign labels or a basis for an accuracy claim.
