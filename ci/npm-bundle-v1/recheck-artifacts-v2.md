# Retained fixture artifact recheck v2

Run from the repository with Python 3 and Node available:

```sh
python3 ci/npm-bundle-v1/recheck-artifacts-v2.py --output /tmp/new-artifact-report.json /absolute/path/to/results.json /absolute/path/to/another/results.json
python3 -W error::ResourceWarning ci/npm-bundle-v1/test-recheck-artifacts-v2.py
```

Every input report must identify its retained `workRoot`, `sourceBuildId` and
case rows. The helper reads the scanner snapshot BUILD_ID and binds it to the
report. It uses each row's filesystem expectation, never its claimed success,
installed-tree or runtime-pass flags. Explicit report paths are required; no
default run selection or skipped-case filter is provided.

For positive cases it independently checks the Ed25519 manifest signature
against the retained operator public key, project/lockfile bytes, signed
dependency locations, each archive's SHA-256 and lockfile integrity, and every
regular archive member against the installed file at that dependency location.
It compares the complete installed regular-file inventory, excluding only the
generated root `node_modules/.pkgxray-install.json`, whose fields are checked
separately. Nested files with that name remain ordinary checked package files.
Symlinks, special files, unsafe archive paths, and unsupported archive types are
rejected. Negative cases require the exact previous sentinel and no other entry.
The test suite creates disposable benign fixtures and never modifies retained runs.

The JSON output has `schemaVersion: 2`, `ready`, `passed`, `total`, `skipped`,
positive/previous-install numerators and denominators, archive/file counts,
`sourceSnapshots`, `inputErrors` and per-case `rows`. Each row records its input
report, ID, expected tree, outcome and structured reason. Positive rows also
include the signed-manifest file digest and per-location archive digest/count.
Exit status is 0 only when every supplied case and source snapshot verifies;
otherwise it is 1. An existing output file is never overwritten.

This is independent byte validation for the retained inert fixtures, not a
general production bundle verifier. Historical signature checking does not
renew expired trust or prove current policy, approvals or revocation status.
It supplements the frozen acceptance runner and audit/network checker; it does
not replace their checks, prove that lifecycle scripts never executed, or claim
that accepted packages are harmless. Bounds are deliberately limited to this
fixture workload (1,000 dependencies, 64 MiB archive, 100,000 members and 512 MiB
expanded bytes per archive). Archive symlinks and bundled node_modules are
unsupported even if another installer could handle them safely.

All three independent checker outputs now include `sourceSnapshots`, with one
entry per raw run report: `{report, reportSha256, sourceBuildId, passed:true}`.
The report path is absolute, source identity is checked against the retained
scanner snapshot, and SHA256 covers the exact bytes parsed in that same read.
Do not recompute a digest from a later read of a possibly changed report.
The readiness collector must compare the complete expected binding sets and
current raw report digests before accepting these measurements. A changed raw
audit timestamp therefore invalidates the old proof instead of refreshing it.
The peer audit checker also requires the persisted terminal JSONL record to
exactly equal the report's terminal audit, including its original timestamp.

Binding regressions use temporary inert fixtures only:

```sh
python3 ci/npm-bundle-v1/test-recheck-bindings.py
python3 ci/npm-bundle-v1/test-recheck-artifacts-v2.py
```

They check source/path/digest bindings, a report changed immediately after its
first read, terminal-audit timestamp substitution with unchanged reason, and
refusal to overwrite old evidence. These hashes establish input consistency,
not independent human review, authenticated ground-truth labels or package safety.
