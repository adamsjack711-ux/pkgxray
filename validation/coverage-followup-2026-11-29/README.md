# Same-input coverage and compatibility follow-up

Two concrete gaps were corrected, and VSIX omissions now have categorical
reporting. The integrated candidate was checked against the original public
snapshot/archive hashes. This is targeted before/after verification of known
gaps, not an independent detector evaluation. [summary.json](summary.json)
records source/build identities, aggregate counts and original/new receipt hashes.

| Area | Before | After on identical pinned inputs |
| --- | --- | --- |
| Skills | 43 files scanned, 83 skipped | 126 scanned, zero skipped; three REVIEW |
| Cargo | Five archive checksums matched, four full artifact inspections | Same five archive hashes; five checksum/identity/text inspections; five REVIEW |
| Actions | Seven skipped reference attempts | Same seven; explained by oversized bundles and one runtime-created checkout path |
| VSIX | 179 unclassified omissions | Same 179: 172 hash-only inventory, seven unsupported executable-language files; three REVIEW |

The [Skills investigation](../skills-xml-followup-2026-11-29/README.md) identified
78 XML schemas and five XML templates omitted solely by filename. These now reach
bounded UTF-8 neutral-text checks, including instruction-injection checks. XML is
not parsed: no entity expansion, schema imports, XSLT or embedded-script runtime
semantics are evaluated. Binary, credential, link and source-budget exclusions
remain. Runtime-referenced files retain executable analysis. All three original
Skills snapshot pins matched and all semantic installation holds remained.

The Cargo identity reader now lexically consumes strings, comments and nested
values, allowing the real memchr multiline description without promoting fake
headers or identity-like lines inside it. It requires one explicit unambiguous
package table with supported name/version strings, and rejects identity aliases,
inheritance, duplicates, malformed tails, unterminated strings and resource-bound
inputs. Its own UTF-8 input cap is 256 KiB and container depth is bounded at 32.
It is not a complete TOML validator or Cargo configuration evaluator: unrelated
scalar ranges and all table/key semantic conflicts are not validated. A second
agent reviewed identity ambiguity and bounds; no blocking issue was found. This
is code review, not an independent security audit.

[Cargo results](cargo-results.json) preserve exact registry/archive hashes and
the new successful inspection of all five original archives. The earlier
[incomplete baseline](../cargo-public-2026-11-29/README.md) remains unchanged.
No selected case was substituted, archive rewritten, checksum relaxed or source
limit increased. Cargo still lacks native behavior/full-graph modeling and
publisher authentication, so all five decisions remain REVIEW.

The [Actions diagnosis](../actions-coverage-followup-2026-11-29/README.md) found
no collector defect: six attempts reference five oversized bundles, and one
references a directory produced by a separate checkout at runtime. Limits and
semantic holds were retained. Actions/VSIX `complete:false` flags combine
collection and semantic limitations; they are not collection-only failure rates.
Repeated reference attempts can contribute more than once to skipped counts.

[VSIX results](vsix-results.json) retain the same three pair pins and six archive
hashes. Fixed omission categories now cross the source-free cohort projection.
No omission in this sample was a source-budget, invalid-text, native-inventory or
scanner-unavailability event. Hash-only assets and unsupported scripts remain
unmodeled; the new categories do not broaden analysis or grant installation.

All nine original public source captures and three VSIX pairs scanned without
errors or pin changes on the integrated candidate. None produced a BLOCK.
These controls remain unlabelled; no malware accuracy, safety or false-positive
rate is inferred. Private source receipts remain outside the repository.

Integrated source `ca681a3cf8bfc760ff52a979c8c20080b9be629e`, runtime build
`be9c27114f67a7e5663cd869e0ed3e5be2aa1e8b84ff481ba477d875e31edcee`:

- **1,429 tests passed, five existing skips, zero failures**; lint passed.
- The 88-case calibration gate and both npm synthetic baseline gates passed.
  The 180 challenge cases and 20 former holdout cases are correlated development
  fixtures, not independent real-world accuracy evidence.
- All 30 surface fixture verdicts matched: 14 BLOCK targets and 16 REVIEW holds.
- [Packed CLI/MCP smoke](packed-result.json) passed, including all twelve runtime
  modules, the new Cargo reader, matching source/packed build IDs, source
  redaction, Jev preview/static parity and disabled-live rejection.
- New XML/XSD candidates reached Jev preview sampling; mocked probabilities zero
  and one could not change static findings or authorization. No public source
  was uploaded and no new live Jev call was made. Prior live Jev evidence and its
  below-threshold injection remain recorded separately.

No target code, workflow, skill, extension or package was executed, built or
installed. Archive acquisition was limited to the five fixed Cargo controls;
other captures were reused locally. No package was published. Detection gaps in
the historical external corpus, independent label adjudication, unsupported
executable/native languages and remote/runtime dependency resolution remain.
