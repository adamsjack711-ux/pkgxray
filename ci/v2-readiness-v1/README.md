# Frozen 2.0 readiness contract v1

The user requested parallel engineering toward Socket-level practical protection
and developer experience, followed by a 2.0 launch only after the agreed work is
in order. `contract.json` records the proposed scorecard as 34 measurable gates;
`acceptance.json` freezes the evaluator's expected outcomes. Hashes were committed
in20f1272 before evaluator implementation. Keep these expectations unchanged;
a reviewed future contract gets a new version, not edited thresholds.

This is a **maintainer-facing validator of submitted, attested measurements**.
It checks artifact hashes, source BUILD_ID, sample counts, skipped cases, repeat
sets, declared provenance, coverage cells, observation periods and numerical
thresholds. It cannot prove that a reviewer is independent, labels are correct,
a machine actually had the reported resources, or a Socket comparison was fair.
Those require review of the referenced evidence and reproducible methods before
any release. A green synthetic unit fixture is never real project readiness.

## Record real evidence

Run from a trusted checkout:

```sh
node scripts/v2-readiness.mjs validation/v2-engineering-reviewed-release-v4/evidence.json
```

Twelve reviewed internal measurements are submitted for the current candidate in
`validation/v2-engineering-reviewed-release-v4/evidence.json` (12/34 gates, not release ready).
They cover six Linux bundle safety measurements, complete supported inventory186/186, offline trust refusal120/120, seeded risk33/33, policy36/36 and mock-provider Jev parity126/126. Risk/policy additionally require the full468timestamped supporting observations. The latter populations retain the full146-case exclusion ledger and do not establish all preparation/trust/layout coverage. Missing records
remain `MISSING_EVIDENCE`, not zero or success. Exit0 means every submitted metric
meets the frozen numerical/format gates; exit3 means readiness is unmet or input
invalid. The release workflow uses `--for-release`: 1.x publishes are unaffected;
major2andlater npm publication requires the complete evidence index before the
credentialed publish job. PR/dry-run validation can still build and test the
candidate to collect evidence without entering publication. This tool never installs, approves packages, publishes,
contacts external services or changes policies.

An index has this shape (hashes/source identity must be actual values):

```json
{
  "schemaVersion": 1,
  "contractId": "pkgxray-2.0-readiness-v1",
  "metrics": [
    {"id":"finding-citations","artifact":"citations.json","sha256":"<SHA256 of exact file bytes>"}
  ]
}
```

Every proof file remains inside the index directory. Proof schema:

```json
{
  "schemaVersion": 1,
  "metricId": "finding-citations",
  "sourceBuildId": "<tested src/artifact BUILD_ID>",
  "evidenceKind": "internal-frozen-fixtures",
  "observedAt": "<measurement completion timestamp>",
  "validUntil": "<expiry timestamp>",
  "rows": [{"id":"unique-case-id","value":1}]
}
```

For fraction metrics, value1 means the event named by the metric occurred; the
contract defines whether a minimum or maximum is desired. False-block value1
is a false block and is bounded above. Count metrics sum nonnegative integers.
Timing metrics use nearest-rank p95; paired install rows must contain actual
`baselineMs` and `candidateMs`, and use the fixed workload/reference-machine
metadata. Every reported rate includes numerator, denominator and Wilson95%
interval. Confidence does not repair biased or correlated labels.

Production evidence also needs a maintainer-reviewed entry in
`approved-datasets.json`. The catalogue registers twelve scoped internal fixture inventories;
independent labels, people and matched comparisons remain unapproved. A proof
cannot approve its own dataset. Each entry binds its case manifest by path/SHA256 and, for independent
measurements, the reviewed population digest. Every expected case and its scope,
group, repeat and cell attributes must be present exactly. Core accuracy metrics
must use one reviewed population. Per-category recall requires at least25cases
per category. Registering independent labels and cohort scope requires review;
new untrusted evidence never updates the catalogue automatically.

Proofs require `observedAt` and `validUntil`; same-build stale results are refused.
Native portability uses an independently fetched Node release schedule snapshot,
not arbitrary self-declared version numbers. Socket intervals must be named
recall/false-block/approved-success deltas, bounded to[-1,1], and demonstrate
noninferiority in the correct direction. These checks do not replace review of
how those intervals or labels were produced.

Additional requirements are visible in the contract: independent-evidence kind
and author/reviewer declarations with a dataset digest; explicit input scope;
required risk groups; three matching complete repeat sets; real native OS/LTS/
cache cells; elapsed observation periods; explicit independent-user consent;
and matched-comparison declarations/intervals. Unknown/skipped/unsupported inputs
cannot pass a required measurement. VM-backed Linux evidence is not native macOS
or Windows evidence. Avoidable REVIEW excludes coverage holds only when their
separate count is reported; missing evidence must never be muted to hit a rate.

Source identity is runtime BUILD_ID rather than a self-referential commit hash:
a validation/evidence-only commit can retain the measured runtime identity.
Keep the tested source commit and all reproduction commands in each lane report
as well. Independently review proof contents before treating a gate as achieved.

## Baseline

All engineering lanes started from b536a89a376266936658a8a2888e74b66f4d0997.
Existing general tests:1224passed/1229total,0failures,5existing optional/platform
skips. Raw log is in `validation/v2-readiness-baseline/general-tests.log`.
The baseline had no readiness evaluator: its new command feature is unsupported,
not a passed feature and not a real-world detection result. Existing signed-
bundle and corpus results retain their own original source identities.

Readiness unit checks:

```sh
node --test test/v2-readiness.test.mjs
```

## Retained bundle evidence binding

`scripts/collect-v2-bundle-evidence.mjs` requires all four independent audit/peer/artifact/native-boundary rechecks
before compiling the original six safety measurements. The reviewed combination additionally joins the two registered inventory/trust populations after their independent byte checks; see `ci/v2-engineering-evidence-v1/README.md`. Each checker binds an exact
set of report paths, runtime BUILD_IDs and SHA256s of the same bytes it parsed.
The compiler refuses changed reports, duplicate/missing bindings, mismatched
source identities, reused workspaces and omitted mandatory check fields. Every
original case expectation, including advisory Jev cases, must remain intact. Measurement freshness comes from the original bound audit
window; recompiling does not reset the seven-day validity period. This guards
against stale or accidentally substituted results, not a dishonest maintainer
who rewrites both records and proofs. The case inventories were frozen from the
original acceptance expectations, not inferred from successful outcomes.

```sh
node --test test/v2-evidence-bindings.test.mjs test/v2-readiness.test.mjs
```
