# Prospective labelled evaluation protocol

This protocol governs the next original-source evaluation of Actions and
Cargo/Rust. It supplements the unchanged [maturity criteria](maturity-target.md);
it does not replace them, change scores or authorize a scan. An execution receipt
must freeze the exact candidate, labels, selections and bounds before evaluation.
There is no retrospective sample-count or accuracy threshold.

## Separate claims and labels

Each private case records these independently:

- Exact identity and byte scope: original archive, selected Git source snapshot,
  or primary-pinned individual source file. A source-file hash is not an archive
  pin. An operator archive hash is not publisher authentication or proof that the
  incident's original archive was obtained.
- Primary incident/control claim, its reporter, immutable evidence reference,
  confidence and limitations. A dependency carrier is not a malicious body.
  Popularity, official repository ownership and lack of an advisory are not benign
  labels.
- A source-behavior annotation for the declared supported relationships: present,
  absent, unresolved or not applicable, with original file/line citations and
  scope. A reported malicious package need not exhibit every supported behavior.
  A legitimate program may intentionally exhibit a source/sink relationship.
- Incident-family grouping and uncertainty. Different package names, versions or
  filenames do not establish family independence. Unknown relationships stay
  unknown; repeated versions and development retests do not create independent
  evidence.
- Exposure, reviewer identity/method and independence. Record metadata exposure,
  source exposure, prior detector use and known outcomes separately. An AI source
  adjudication is identified as such and is not described as a human security
  audit. Prior third-party human review is a separate claim with its own criteria.

Cargo-vet full-version audits can support control selection within their stated
criteria. They do not by themselves attest a particular archive SHA-256 if the
audit record contains no checksum. A current registry checksum, an audit version
and a byte-specific new source annotation remain separate evidence fields.
Neither safe-to-run nor safe-to-deploy is an unrestricted safety guarantee.

## Strata and scope

Preserve the declared evaluation strata rather than dropping difficult cases
after outcomes are known:

- Actions workflow permissions, checkout and script-request relationships.
- JavaScript Action input bindings, mutation/control/helper/import contexts,
  process argument roles and sensitive-origin request-body relationships.
- Encoded shell staging as a conditional configuration/source relationship,
  separate from the decoded program's intent or execution.
- Cargo build/procedural-macro roles and typed environment/file values through
  mutation, branches and local calls to stdout, file-write or process-argument
  launch requests; generic main facts remain distinct from verified role facts.
- Native/opaque code, unresolved external libraries, feature/build selection and
  dependency-graph coverage as explicit limitations, rather than safe results.

Implementation remains subject to its prospectively frozen supported scope and
gap ledger. A declared but unimplemented stratum is reported as incomplete, not
quietly removed to improve results. The independently reviewed adequacy assessment
must consider family and stratum breadth, legitimate neighboring behavior,
unsupported cases, annotation confidence and exposure. No automatic score follows
from a count, a pass rate or this protocol.

## Freeze and separation

1. Register case IDs, primary claims, family groupings and exact expected byte
   identities privately before acquisition. Preserve failures and excluded
   candidates with reasons. An independently declared individual-file case is
   not a replacement for a failed original-archive case.
2. Opaque acquisition may hash and seal bytes under a separately frozen bounded
   contract. It may not list, extract, inspect, execute or scan them. Use private
   directories, exclusive regular single-link files, no silent redirects/retries/
   mirrors, and categorical failure receipts. Never overwrite an earlier receipt.
3. Freeze a clean candidate revision and runtime/package identity before opening
   reserved sources. Record the supported threat model, fixed parser/work/source
   caps, configuration, cancellation and output limits.
4. Authorize bounded source verification/extraction separately. Verify the exact
   original byte scope before analysis. A missing/mismatching original remains
   not run; never substitute a current same-version replacement or reconstruction.
   No compiler, dependency lifecycle or target program may execute.
5. A source adjudicator receives the original bytes and primary evidence but no
   scanner outputs, detector implementation or developer findings. Record any
   unavoidable loss of blinding. An AI adjudicator must start in a fresh
   fork-none context without inherited detector, code, results or developer
   history. Anyone who already reviewed this implementation cannot be described
   as its blinded source adjudicator. Seal labels and their hashes before scanning.
   Developers do not inspect reserved bodies or labels to tune the frozen build.
6. Run the frozen candidate under the declared bounds. Keep complete private
   outcomes, errors, coverage and receipts. Public results contain only reviewed
   aggregates and provenance hashes; follow the repository security policy.
7. Unseal and compare only after evaluation. The case is then exposed and cannot
   be advertised as untouched in a later tuning cycle. Later retests are separate
   development observations with the original result retained.

Disagreement or insufficient confidence in either incident/control labels or
source annotations stays unresolved/unknown in the sealed labels and selected
denominator. Do not force binary labels or use scanner outcomes to revise them.
Any later independent correction requires a new versioned receipt, its reason
and the original label retained; it does not retroactively restore blinding.

## Outcome and denominator rules

Maintain unique case and family denominators, plus per-phase evaluation counts.
Never sum repeated selections across phases as new cases. Report all selected,
acquired, original-byte-verified, scanned, BLOCK, REVIEW, SAFE, scan-error and not-run
counts. Acquisition failures are not scanner errors, detections or measured false
negatives. Unknown status, coverage and truncation fields remain unknown.

Report the scanner's policy decision separately from each annotated behavior
relationship. REVIEW is a hold, not a malicious classification. A source fact is
not completed execution or exfiltration. A whole-program malicious label does not
turn an unrelated REVIEW finding into confirmed detection. Report false BLOCKs on
scoped controls separately from conditional source facts those programs legitimately
contain. Do not call all controls false positives because installation is held.

Any supported-subset behavior comparison must show its own annotation denominator
and the complete selected-case denominator alongside it. Unsupported, unresolved
and error cases cannot vanish from the headline report. Do not combine advisory
identity matches, source relationships and original malicious-body detection into
one accuracy percentage. Quantitative inference requires a separately reviewed
prospective sampling/analysis plan; this protocol alone supplies none.

## Jev, engineering and release

Real/private corpus bodies and case mappings are not sent to live Jev. Test its
original-source handling and advisory-only policy using inert fixtures and mocked
extremes, comparing full static reports and the actual authorization policy.
Installation authorization remains false regardless of advisory output.

Synthetic regressions, formerly inspected holdouts, packed smoke checks and remote
compatibility jobs are engineering evidence, not independent accuracy. Configured
CI is not executed CI. Published/operational maturity requires the actual reviewed
release, documented operator/platform configuration, update/rollback checks and
operational evidence; neither a version bump nor a package archive supplies it.
