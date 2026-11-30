# Pre-registered labelled source evaluations

`scripts/summarize-labelled-corpus.js` audits metadata from frozen selection,
acquisition and static-scan receipts. It does not acquire, extract, inspect,
import, execute or upload sample source. Actual source scans use the existing
offline surface-cohort runner; their original receipts remain unchanged.

Every metadata input requires its separately supplied SHA-256 and a private,
owned, canonical, single-link regular file, bounded to 1 MiB. The selection holds
up to 128 fixed cases with a surface, incident family, partition, label scope,
exposure declaration, primary-evidence receipt hash and exact origin identity.
Unknown original versions/commit IDs/checksums stay explicit nulls. They cannot
be promoted to available source or replaced by later same-version bytes.

An acquisition manifest must cover every selected case exactly once. It records
available, sealed, unavailable, unverified or pending status. Available source
requires a bound snapshot and attestation receipt; Git origins require their
repository/full revision and Cargo origins require their exact version/original
archive assertion. The summarizer checks receipt consistency and snapshot pins;
it does not independently re-fetch or certify primary labels or origin claims.

Keep related incidents in one partition. The tool rejects family, original-byte
identity and available-snapshot overlap across development/reserved/control
partitions. Previously inspected payloads belong in development. A reserved
result requires a candidate-freeze contract recorded before the scan and a
metadata-only exposure declaration. One operational reserved case is not an
independently blinded or population-representative holdout.

A run contract binds the original registration hash, source revision, scanner
build, frozen time and clean-source preflight receipt. Its build and source
identity must agree with the scan report. If a strict guard blocked the tool's
own provenance subprocess, raw `sourceRevision: null` remains visible; a pinned
preflight supplies the separately reported revision. This is an attestation,
not a fabricated revision in the original scan receipt. Unexpected execution,
network, Jev, artifact-fetch flags or early reserved outcomes reject aggregation.

Reporting normalization may reference an earlier frozen registration through
`registrationSha256`. It must preserve original selection, labels, identities
and timestamps; it is not a new pre-scan registration. Retain the normalization
sidecar, original receipt hashes and any identifier mapping privately.

For acquisition-only reporting, supply the selection and acquisitions paths and
their hashes. For a completed evaluation, also supply the raw baseline receipt,
run contract and their hashes:

```sh
node scripts/summarize-labelled-corpus.js \
  --selection "$selection" --selection-sha256 "$selection_sha" \
  --acquisitions "$acquisitions" --acquisitions-sha256 "$acquisitions_sha" \
  --baseline "$baseline" --baseline-sha256 "$baseline_sha" \
  --run-contract "$contract" --run-contract-sha256 "$contract_sha" \
  --output "$aggregate_output" --private-output "$private_output"
```

The optional private output requires a canonical, owned 0700 parent outside this
checkout. It cannot alias the public output. Both outputs use no-clobber writes
and mode 0600; keep private case mappings outside git. Public output excludes
case IDs, repository/package identities, paths and per-case verdicts. It reports
selected, scanned, error and not-run counts, coverage counters and distinct
SAFE/REVIEW/BLOCK observations by surface, phase and label scope. Unsafe or
unknown authorization states remain visible. Overflowed/unknown coverage totals
remain null rather than imprecise values.

Direct-source, dependency-carrier, metadata-only and unlabelled-control outcomes
are separate. REVIEW does not count as a malicious BLOCK; an advisory-only BLOCK
does not establish payload detection. Unlabelled controls cannot establish a
benign false-positive rate. Accuracy and independent-holdout claims remain null
or false. Phase summaries are not cumulative unique-case counts: preserve case
IDs privately when combining phases and never add repeated selections as new
independent samples.

No detector threshold, source budget or verdict is changed by this tool. No
sample or per-case bypass detail belongs in the public repository; follow
[the security policy](../SECURITY.md). These checks provide metadata consistency,
not an OS sandbox, trusted-label certification or installation approval.
