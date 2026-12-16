# Public Actions coverage diagnosis

The three previously selected Actions source captures were checked again as
data. A new offline plan matched all three original source pins. Bounded direct
scanner reads then diagnosed the seven reported skipped collection attempts;
no new remote acquisition, target execution, build, installation or Jev upload
was requested. [summary.json](summary.json) binds the input pins, original
receipt hash, diagnostic-plan hash, scanner source/build and categorical totals.

| Omission category | Reference attempts | Distinct targets | Interpretation |
| --- | ---: | ---: | --- |
| Oversized local JavaScript entrypoint | 6 | 5 | Every selected bundle exceeds the unchanged 262,144-byte per-file cap |
| Runtime checkout directory absent from capture | 1 | 1 | A workflow requests a separate checkout path before referencing it locally; that runtime-created tree is absent from the captured repository |

The five oversized bundles range from 1,348,912 to 3,932,728 bytes. Checkout's
main and post both refer to one bundle, so the collector reports two skipped
attempts for that one unread file. The original `skippedFiles` total of seven
must not be described as seven distinct unread source files. All three captures
still read their same total of 29 source files and remain REVIEW. The oversized
bundles were not scanned or uploaded; the absent runtime checkout was not fetched
or synthesized. None of these omissions demonstrates malware or benignity.

The previous public cohort table called `sourceCoverage.complete` a collection
completeness flag. That label was too narrow for Actions: the scanner sets the
flag false for semantic limitations in every Actions result, even if every
selected file was read. It covers remote actions, imports, containers, downloaded
scripts and workflow execution that this scanner does not resolve. The table's
header and interpretation have been corrected; original raw JSON receipts,
selection and counters remain unchanged. A false flag is not by itself evidence
that a file failed collection, and a quiet fully collected fixture still cannot
authorize execution.

No collector defect was established by these seven omissions. Increasing the
per-file cap or removing semantic holds merely to improve these results would
change the supported scope, so neither was done. Parser/runtime analysis of
large bundled entrypoints, resolving runtime workspace checkouts and complete
workflow semantics remain separate work. This follow-up adds diagnostic
interpretation, not malware accuracy, recall or a false-positive estimate.

Diagnosis used source `40bce62297f26bc6dc8df05ee5c9beb3e2b23c7e` and runtime build
`f120f1d1e97ccf4378d7fd2558cbb4cdfe7dae500544e0a14db995e8aad4248e`.
The older cohort retains its earlier build identity. The later build's only
runtime change before this diagnosis was Python wheel metadata reporting; no
Actions scanner code, collector limit or detector threshold changed.

The exact temporary diagnostic manifest and plan remain private beside the
original captures; public evidence returns hashes, sizes, categorical omissions
and public input identities rather than source payloads. The source-file sizes
and absent directory were checked against the unchanged captured tree.
