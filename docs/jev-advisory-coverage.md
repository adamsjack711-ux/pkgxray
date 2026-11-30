# Jev advisory coverage

Jev remains optional and advisory. It cannot approve, block, sign, promote or become a prerequisite for installation. Scanner decisions and byte-bound approvals remain authoritative. A low probability is not a package safety judgment.

The source selector keeps the existing limits: at most eight excerpts, at most 2,048 UTF-8 bytes each, one excerpt per isolated request. Within each existing priority class it now selects distinct locally redacted excerpt text before repeating identical text. Deferred duplicate files can still receive their own request if slots remain. They never inherit another file's classification, citation or covered ranges. Lower-priority novel text does not displace stronger duplicate text.

This addresses a measured retrieval miss in the earlier live evaluation: ten identical quoted examples sorted before a distinct directive, so all eight requests went to the quotations and the directive was never sent. The new local regression selects that target without increasing the request cap. The unchanged authored54 labels and static reports still pass their selection checks. This is not a new live model-quality measurement, independent attack accuracy or general malware recall. The earlier live observations remain unchanged.

Finite coverage gaps remain. More than eight distinct strong candidates can still exhaust the cap. Within a file the current hint finder retains only its first two matches; a directive can still sit outside every selected head, hint and tail window. Quotation disclaimers are untrusted text, so this change does not blindly suppress quoted material. No fixed cap guarantees detection against unbounded decoys.

Bundle advisory output now retains two source-free summaries on its separate stderr advisory record:

- `selection` describes planned local excerpt selection: supplied bytes, unique original bytes covered, omitted bytes/files/ranges, sensitive exclusions and truncation. `completedSelection` is true only when all selected requests completed. These counters are not a claim that the entire package was reviewed. Failed or unavailable requests keep that distinction explicit.
- `scope` describes the earlier bundle prefilter: README plus the first finding entries, at most eight candidates and64KiB per file. Counts include duplicate, invalid, unreadable, nonregular, changed and oversized candidates. Scanner inventory counts are identified as scanner inventory; missing inventory stays `null`. A scanner coverage flag is not complete Jev package coverage. `packageCoverageComplete` remains false.

The summaries contain fixed scalar fields, not excerpt bodies, provider error bodies, raw request payloads or omitted private paths. Source content still passes the existing sensitive-file exclusion and local redaction before upload. Those checks do not establish complete secret detection. A failed advisory cannot change an install decision.

For generic evidence/guard review, `--jev-review-dry-run` previews the selected upload without sending a request. Inspect omissions before opting in. A deliberately narrower follow-up view may help a human investigate an omitted file, but it is a separate advisory view and cannot represent a complete package review. Any extra live requests require their own authorized budget and scope.

The frozen local regression matrix and exact reproduction command are in `ci/jev-coverage-v1`. All model responses in that runner are mocks. Its all-distinct saturation and first-two-hint cases explicitly test disclosure of known gaps; they do not count as detecting those attacks. A code change creates a new scanner build ID, so earlier runner, privacy and release evidence cannot transfer automatically.

Bundle preparation invokes the optional `onAdvice` output callback once per advisory without awaiting its result. Getter and synchronous callback errors are contained, and native Promise rejections receive a handler. Arbitrary returned thenables are not inspected or assimilated. This isolates output failures from preparation; it cannot preempt an operator callback that never returns synchronously.
