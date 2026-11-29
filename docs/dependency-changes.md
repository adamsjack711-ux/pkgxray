# Offline dependency change review (experimental)

Compare two **local observation snapshots** before merging an npm update:

```sh
pkgxray changes --before before.json --after after.json --policy changes-policy.json --format json
```

No package is acquired, installed or executed, and no network request is made.
A policy pass is a comparison result, **never installation approval**. Imported
observations are caller-supplied: this command does not authenticate receipts,
verify archive bytes or independently validate a claimed provenance signature.
Use the existing guard, exact-artifact receipts and signed-bundle path for that.

## Snapshot format

Each JSON snapshot has `schemaVersion: 1`, the project's `manifest`, its complete
npm lockfile as `lock`, and `evidence` keyed by the lockfile installation location
(for example `node_modules/alpha`). Each evidence entry contains:

- `binding: { name, version, integrity }`, exactly matching that locked artifact;
- `observedAt` and `validUntil` ISO timestamps, valid at comparison time;
- `manifest: { scripts, license, maintainers, provenance }` observations. Scripts
  are a map of inert text, license a string, maintainers an array of names (not
  emails), and provenance an object with `status` of `verified`, `absent` or
  `invalid`. Missing/unavailable observations remain unknown;
- `outcome`: the existing fresh guard/scanner result with `report.findings` and
  complete comparable `assessment` context. Source/CVE coverage and behavioral
  holds are checked using the existing upgrade comparison.

Do not copy descriptions or claimed repository links into an approval decision.
A changed maintainer list is a difference between supplied snapshots, not proof
of an ownership transfer, account compromise, or historical registry evidence.

## Explicit policy

Policy JSON requires `schemaVersion: 1`, `allowedRegistries` (HTTPS origins),
`requiredEvidence` including `source` and `vulnerabilities` (optionally
`provenance`), and `rules` mapping observed categories to `block`, `warn`,
`monitor` or `ignore`. No global project configuration can silently replace this
policy. Unmapped categories, malformed/missing policy and incomplete evidence
remain REVIEW. Ignoring a category cannot clear a required-evidence hold.

For an explicit exact-string license deny policy, set `deniedLicenses` to an
array of observed license strings and set `rules["license-policy-violation"]` to
`block`. The check covers added, changed and unchanged packages. This is literal
policy matching, not SPDX-expression parsing or a legal compatibility opinion.
Missing/empty license observations remain unknown.

New packages' nonempty lifecycle scripts and absent/invalid provenance are
introduced observations evaluated by their configured rules, even though there
is no old package manifest to compare. Required verified provenance must agree
with the supplied provenance observation; a `verified` check cannot mask an
`invalid` or `absent` observation.

Dependency context categories are `dependency-added`, `dependency-removed` and
`dependency-updated`. Fact changes include `dependency-source-change`,
`dependency-integrity-change`, `lifecycle-script-change`, `license-change`,
`ownership-change` and `provenance-change`. Scanner finding categories use their
existing names. Policy is explicit even for informational introduced findings.

Results contain exact-location dependency and nearest-resolution edge deltas,
factual changes with SHA256 values and JSON references, introduced observations,
and observations **not seen** in comparable completed scans. Silence is not a
claim that a vulnerability or harmful behavior was resolved. Raw command/source
text is not repeated in the compact output. Use the JSON references to inspect
original evidence as inert text.

Exit codes: **0** comparison policy pass; **2** policy block; **3** incomplete,
unsupported or requires review. `installationApproved` is always `false`.

## GitHub Action

Use `changes-before`, `changes-after` and `changes-policy` with paths inside the
workspace, instead of `lockfile` or `package`. The Action uses its own revision's
bundled scanner. A completed warning follows `fail-on`; an incomplete comparison
fails regardless of `fail-on` or a workspace `failOn: never` setting. It never
posts source text as workflow commands or grants installation permission.

**Trust boundary:** the workflow must generate observations using trusted scan
preparation and obtain policy from a protected maintainer-controlled revision.
A pull request author can fabricate observations or weaken a PR-authored policy.
This comparison does not authenticate imported snapshots and must not be used as
the sole approval or mandatory security gate over attacker-authored snapshots.
The local [authenticated observation CLI](authenticated-changes.md) now produces
and verifies signed scanner observations from exact local archives. The Action
integration and protected PR evidence production remain 2.0 work; these existing
Action inputs still provide raw offline change intelligence and explicit holds.

## Scope and validation

v1 supports npm lockfile **v3**, registry semver edges, scoped/nested/dev packages,
complete resolved trees and approved HTTPS origins. Workspaces, aliases,
peer/optional dependencies and platform-specific trees are **unsupported** here;
they are not silently dropped or counted as passes. Any own `os`, `cpu` or
`libc` field on the project manifest or any lock entry is explicitly refused,
including empty, null or malformed values; absent fields remain supported. No
host-platform compatibility is inferred. Inputs are bounded regular
UTF-8 JSON files under 8 MiB. This review scope is independent of future bundle
capability expansion.

Run the frozen 48-case matrix with `node benchmark/update-review-v1/run.js` and
unit/Action regressions with:

```sh
node --test test/dependency-changes.test.js test/github-action.test.js test/upgrade-diff.test.js test/recheck-version-drift.test.js
```

These are maintainer-authored harmless regression fixtures, not the proposed
200 independent PR cases, production detection accuracy or Socket parity.

Independent root review found added-package lifecycle/metadata false passes, contradictory provenance and unsafe malformed-category output. The separately frozen v1.1 contract adds 12 regressions without changing the original48 expectations: `node benchmark/update-review-v1/run-v1.1.js`.

Policy actions use only explicitly configured own properties. Unknown category text is represented by a digest (including informational not-observed entries), not echoed as arbitrary report text. The separate v1.2 contract covers prototype-key policy lookup: `node benchmark/update-review-v1/run-v1.2.js`.

The separate v1.3 contract covers explicit platform-field refusal and a benign unconstrained control: `node benchmark/update-review-v1/run-v1.3.js`.
