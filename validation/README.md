# At-scale validation cohorts

This harness runs static guard checks over selected public packages. Popularity
is not a benign label: heuristic BLOCK results need manual review before they
can be classified as false positives. Labelled-fixture evaluation lives in the
[calibration benchmark](../benchmark/). Neither is a global accuracy estimate.

## Actions/Cargo maturity and candidate evidence

The [current maturity pointer](current-maturity.json) remains Actions **7/10**
and Cargo/Rust **7/10**, tied to its assessed source snapshots and unchanged
rubric. A newer build or synthetic test does not inherit an original-case result.

- [Reviewed MCP transport fix](mcp-stdin-transport-fix-2026-11-30/README.md)
  records current **db7fc43** runtime, awaited notification writes, fatal pipe
  error handling and safe fixture teardown. The explicit host suite passed
  1973 tests with five skips and no failures; lint passed. Its [exact packed
  artifact](packed-db7-current-2026-11-30/README.md) passed 31 module checks,
  24 CLI cases and five MCP flows. Its [five-profile Linux matrix](linux-full-suite-db7-2026-11-30/README.md)
  passed 9760 tests, with zero failures and 130 explicit skips.
- [Current retained Linux checks](linux-retained-db7-2026-11-30/README.md)
  passed three profiles on the same 5bbd archive; the separate [Python reader
  supplement](linux-python-readers-supplement-db7-2026-11-30/README.md) passed
  five selected tests. Neither relabels full-matrix skips as passes.
- [Current local maintainer gates](db7-local-release-gates-2026-11-30/README.md)
  preserve 78/88 exact calibration verdicts with a passing baseline gate,
  180 exposed adversarial cases, 20 exposed former holdout cases, docs
  10 passes/one optional skip, lint and eight website pages. These are regression
  results, with no independent accuracy or score increase.
- [Published-version local restoration](published-153-db7-restoration-2026-11-30/README.md)
  verified exact published 1.5.3 → db7 candidate → published 1.5.3 on common
  CLI/MCP/policy interfaces. Complete restored reports matched; new adapter
  availability was absent → present → absent. This performed no system install,
  publication or production deployment and supplies no new empirical case.
- [Clean revised Node 20 checks](linux-mcp-stdin-db7-2026-11-30/README.md)
  retain a safe fixture-only control, two targeted passes and 84 related passes
  with one sandbox skip, unchanged source and confirmed cleanup.
- [Frozen 65c Linux full matrix](linux-full-suite-65c-2026-11-30/README.md)
  preserves the genuine Node 20 pipe failure: 9754 passes, one failure and 130
  skips across five profiles. Its [retained artifact checks](linux-retained-65c-2026-11-30/README.md)
  and [Python supplement](linux-python-readers-supplement-65c-2026-11-30/README.md)
  remain separate passing checks on that older snapshot.
- [Earlier Node 20 attempt](linux-mcp-stdin-error-45a-2026-11-30/README.md)
  remains overall not clean despite passing tests: an untracked core was
  discarded, and its origin remains unknown. A later fixture diagnostic does
  not retrospectively identify it.
- [Additional original opaque acquisition](cargo-additional-original-acquisition-2026-11-30/README.md)
  records one separately frozen derived cache HEAD and GET, with raw original
  bytes matching the preselected primary-report hash. Manifest verification,
  source preparation/adjudication and scanner evaluation are separate phases.
- [Additional original archive availability](cargo-additional-original-availability-2026-11-30/README.md)
  retains one HTTP 404 and one deadline with unknown mirror status. No archive
  body, source analysis, label or scanner result was acquired in that phase.
- [Cargo materialized namespace fix](cargo-materialized-namespace-fix-2026-11-30/README.md)
  records the later **65c64e** runtime, pre-extraction implicit-directory/depth
  limits, scoped independent review and merged host suite (1963 passes, zero
  failures, five skips). Its [exact packed archive](packed-cargo-namespace-65c-2026-11-30/README.md)
  passed 31 module, 24 CLI and five MCP checks, plus a checksum-bound namespace
  rejection requiring one listing and zero extraction/permission commands.
- [Workflow source identity fix](actions-workflow-source-links-fix-2026-11-30/README.md)
  records the later **82464ff** runtime, scoped independent code review and
  merged host suite (1954 passes, zero failures, five skips). It rejects linked
  or replaced workflows before capture/Jev handoff; earlier ae7 artifact and
  platform results do not transfer to this changed runtime.
- [Packed workflow source exclusion](packed-workflow-source-boundary-824-2026-11-30/README.md)
  retains the preceding 82464ff artifact's actual SDK and fifth keyless MCP
  boundary checks. It remains a separate snapshot from the later 65c archive.
- [Three frozen original workflow evaluations](actions-three-frozen-workflow-evaluation-2026-11-30/README.md)
  retain exact capture, independent source-only labels and the observed workflow
  coverage gap, without detection-accuracy claims.
- [Conditional workflow secret templates](workflow-secret-request-templates-2026-11-30/README.md)
  record the later implementation, independent code review, full-suite checks,
  exact archive retention and actual keyless MCP/Jev parity. This is a different
  runtime, with its platform and empirical requirements still pending.
- [Installer-compatible Linux full suite](linux-full-suite-ae7-2026-11-30/README.md)
  records five passing profiles for source 8453/build ae7, preserving the earlier
  npm 10.8.2 failures and all 26 skips per profile.
- [Exact retained ae7 packed matrix](retained-ae7-packed-candidate-2026-11-30/README.md)
  records three passing Linux profiles using the same actual 209-file archive,
  plus host checks and keyless original-only Jev preview parity.
- [Ae7 local release gates](ae7-local-release-gates-2026-11-30/README.md)
  retain synthetic regression, documentation and website results for that build,
  with setup failures separate from the corrected rerun.
- [First verified original Cargo evaluation](cargo-first-original-frozen-evaluation-2026-11-30/README.md)
  records one checksum-bound original archive, independently sealed source
  labels and a valid REVIEW result. All three Rust files abstained; it is not
  a successful behavior detection or an accuracy estimate.
- [Known workflow development replay](actions-known-workflow-development-replay-ae7-2026-11-30/README.md)
  records three conditional template chains in one matched file and two
  abstentions. All three cases were previously exposed; no independent cases,
  label comparison, accuracy estimate or maturity points were added.
- [Exact archive release precheck](ae7-release-archive-precheck-2026-11-30/README.md)
  records a completed clean OSV check on the retained candidate bytes, with the
  scanner self-source check intentionally disabled. This is not publication.
- [Ae7 packed update and restoration](ae7-packed-transition-2026-11-30/README.md)
  records five inert cases with identical complete reports and authorization
  after restoring the prior unpublished candidate; no production update occurred.
- [Python-enabled Linux reader supplement](linux-python-readers-supplement-ae7-2026-11-30/README.md)
  records five selected passing security controls and four prospectively filtered
  tests. The earlier full-suite matrix retains all its original skips.
- [Release reconciliation](release-reconciliation-candidate-2026-11-30/README.md)
  and [local release gates](candidate-160-local-release-gates-2026-11-30/README.md)
  preserve the earlier candidate's upstream security fixes and artifact checks.
- [Linux full packed matrix](linux-full-packed-candidate-2026-11-30/README.md)
  records three earlier-runtime passes and its 211-file versus canonical
  208-file archive difference. It is not a test of the later workflow reader.
- [Cargo original-source metadata follow-up](cargo-original-git-metadata-followup-2026-11-30/README.md)
  retains unavailable or unpinned leads without source substitutions.

All are scoped snapshots. Private source, identities, labels and per-case
outcomes remain outside Git; none establishes publication or installation approval.

## Current default: dated, version-pinned utility cohort

The [2026-11-30 UTC snapshot](cohorts/npm-utility-popularity-2026-11-30/README.md)
contains 250 npm Registry `keywords:utility` search results in popularity-weighted
response order. It freezes exact versions, the public response and its SHA-256
before scanning. It is not a global npm ranking or a download ranking. No scan
batch was run to create it. The archived source and offline replay command are
committed; the two-entry ingestion fixture runs without network in CI.

Historical lists, runs and their original labels below are preserved. They must
not be presented as current global ranking results.

## 2026-10-13 post-1.2.0 engineering rerun

This run used the committed `src/data/top1000.txt` name list (the historical
2019 most-depended-upon cohort) and resolved current registry versions. It is a
stress/regression study, not a refreshed most-downloaded ranking. A concurrency-8
bulk pass used 40-second per-package deadlines; incomplete large packages were
retried at lower concurrency with 120/180-second bounds. The combined result was
998 completed scans: 160 ALLOW, 807 REVIEW, 30 known-vulnerability blocks, one
documented `pm2` persistence-capability block, and zero candidate heuristic
false blocks. Two archives remained fail-closed acquisition errors: one manifest
identity mismatch and one listing the extractor could not parse safely.

The run exposed and fixed three real engineering defects before the final
aggregate: reusable-workflow provenance false blocks, a web3/release-script pair
of behavioral false blocks, and quadratic flow-state aggregation on generated
export barrels. It also fixed timeout attribution and whole-process-tree cleanup
in this harness. Raw rerun artifacts were kept outside the repository; reproduce
the study with the commands below rather than treating this aggregate as a
committed per-package verdict list.

## 2026-07-19 revalidation (current)

The earlier run below ranked by **depended-upon count** from a fixed
[2019-ish gist](https://gist.github.com/anvaka/8e8fa57c7ee1350e3491). A fresh run
ranked the top-1000 by **real last-week download counts** (npmrank pool →
`api.npmjs.org/downloads`) as of 2026-07-19:

| metric | result |
|---|---|
| packages scanned | 1000 |
| **heuristic false blocks** | **0** (after the retune below) |
| correct known-CVE blocks | 3 — `elliptic@6.6.1`, `request@2.88.2`, `xlsx@0.18.5` |
| review / safe / scan-error | 661 / 334 / 1 |

**One false block was surfaced and fixed.** `registry-url@7.2.0` (100M+
downloads/wk) blocked on `credential-access` — it reads `.npmrc` **only** to
parse the `registry` URL, with no `_authToken` reference and no network egress.
Root cause of the miss: this package was **not in the depended-upon list** the
earlier validation used, so the `.npmrc` heuristic (which predates that run) was
never exercised against it. Fix: an `.npmrc` read with no auth-field reference
and no network sink is now `INFO`, not a block; `registry-url` is a committed
benign fixture (`benchmark/corpus/benign/npmrc-read-for-registry-url.json`) so
the gate covers it. **Lesson: rank the validation list by the metric the claim
is about (downloads), and refresh it — a stale list hides real false blocks.**

The full per-package results for this run live in the batch-scan workspace
(`~/pkgxray-scan/results/top1000/`) with the calibration writeup at
`~/pkgxray-scan/reports/calibration.md`.

## Earlier run (2026-07-11, depended-upon snapshot — history)

The historical harness used the 1,000-name most-depended-upon list. Its
heuristic BLOCKs are candidates for investigation; calling them false positives
requires a separate review of the package and the cited behavior.

## Run it

```bash
node scripts/validate-at-scale.js                 # 250 frozen utility versions
node scripts/validate-at-scale.js --limit 100     # first 100 frozen versions
node scripts/validate-at-scale.js --concurrency 8 --timeout-ms 40000
```

Default output: `validation/results/npm-utility-popularity-2026-11-30/`.
Use `--out-dir` to choose another destination:
- `report.md` — human-readable summary (the headline table + any false blocks)
- `results.jsonl` — one JSON record per package (decision, grade, findings, timing)

The compatibility exit gate is `0` when unresolved heuristic BLOCK candidates
are zero. It does not certify that a cohort is benign or establish an accuracy rate.

## MCP cohort (separate figures, never merged)

The published calibration numbers are npm-centric, and the README concedes the
MCP/agent-tooling ecosystem is over-blocked without giving a number. This
cohort exists to measure that number — **separately**. MCP results live in
their own out-dir and their own stats artifact; they are never folded into the
top-1000 / npm figures.

The target list comes from the **official MCP Registry**
(`registry.modelcontextprotocol.io`). It holds latest versions of active servers,
npm packages only, with duplicates removed, and it is sized for one scan pass.
Entries are collected in registry cursor order up to the cap, because the
registry has no download ranking, and the file is sorted by identifier so diffs
stay stable. It records inputs only, names and versions, and no verdicts:

- [`mcp-registry-targets.txt`](mcp-registry-targets.txt) — the list
- [`mcp-registry-targets.meta.json`](mcp-registry-targets.meta.json) — source,
  fetch date, counts, regeneration command

```bash
node scripts/build-mcp-target-list.js       # refresh the list from the registry

node scripts/validate-at-scale.js \
  --cohort mcp --list validation/mcp-registry-targets.txt \
  --emit-stats validation/results/mcp/stats.json --run-id $(date +%F)-mcp
```

Results land in `validation/results/mcp/` (report + jsonl as above). The
`--emit-stats` artifact has the exact shape of `website/stats/data/<runId>.json`:
false-block figures from the scan, catch-rate figures from
`node benchmark/run.js --json --cohort mcp` (fixtures tagged `"cohort": "mcp"`
in the committed corpus — today a small denominator, reported as-is). Nothing
publishes automatically: review the artifact by hand, then copy it into
`website/stats/data/` and rebuild the stats site.

## What counts as a false block

The gate is deliberately precise. A `block` decision is only a **false block**
when it is *heuristic-driven on a genuinely-benign package*. Three block classes
are **not** false blocks and are reported separately:

- **known-CVE blocks** — the package has a published OSV vulnerability. Blocking
  it is correct; pkgxray must never allow a published vuln away.
- **defensible blocks** — the package genuinely performs the flagged high-risk
  operation (see [`defensible-blocks.json`](defensible-blocks.json); e.g. `pm2`
  installs systemd/init boot persistence via its documented `pm2 startup`
  feature). These are true positives a security team *should* review. The list
  is committed and audited — it must never be used to hide a real false positive.
- **errors** — the package no longer resolves (unpublished/renamed since the
  corpus snapshot). Recorded as `error`, never as a block.

`review` is **not** a false positive either. It is the middle tier, and it exists
for governance and provenance signals: a single maintainer, missing provenance, a
build artifact that diverges from git, a dual-use URL shortener in an error link,
and so on.

## The corpus

The default is the [dated utility search cohort](cohorts/npm-utility-popularity-2026-11-30/README.md).
[`top1000.txt`](../src/data/top1000.txt) preserves the 2019 most-depended-upon
name list ([source](https://gist.github.com/anvaka/8e8fa57c7ee1350e3491)). To use
that historical list explicitly, pass `--list src/data/top1000.txt --cohort legacy-2019`.
Its names alone do not reproduce exact archive identities; current resolution,
advisories and source availability can differ. Failed acquisitions remain errors.

## Feeding results back into the engine

Every genuine false block this surfaces becomes a **benign fixture** in
`benchmark/corpus/benign/`, so the calibration gate in CI locks the fix in
permanently. The top-1000 run that prompted this harness turned up 22 false
blocks across about 7 detectors:

- dual-use link shorteners
- shell-completion installers
- transform test fixtures
- a decode and an `eval` sitting together in a minified bundle
- build artifacts that diverge from git
- example IPs and license URLs in comments
- deleted repos

Each one was calibrated and captured as a regression fixture.
