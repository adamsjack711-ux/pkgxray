# Provisional engineering-maturity reassessment

This is a new dated assessment after public input cohorts, opt-in large Actions
inspection, Go h1 verification, VSIX script text and expanded Jev probes. It uses
the **same five equally weighted 0–2 criteria** as the
[original scorecard](../scanner-maturity-2026-11-29/README.md), whose files remain
unchanged. The scores are manual engineering judgments, **not detection
accuracy, safety probabilities or an independent security audit**.

| Assessed tool/layer | Input | Behavior | Evidence | Engineering | Release | Total | Prior |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| npm reference, established published baseline | 2 | 1 | 1 | 2 | 2 | **8/10** | 8 |
| Python wheels and limited source checks | 2 | 1 | 1 | 2 | 0 | **6/10** | 6 |
| GitHub Actions | 1 | 1 | 1 | 2 | 0 | **5/10** | 4 |
| Agent skills/plugins | 1 | 1 | 1 | 2 | 0 | **5/10** | 4 |
| Selected Cargo/Rust artifact path | 2 | 0 | 1 | 2 | 0 | **5/10** | 5 |
| Selected public Go module artifact path | 2 | 0 | 1 | 2 | 0 | **5/10** | 3 |
| VSIX update adapter | 1 | 1 | 1 | 2 | 0 | **5/10** | 4 |
| New cross-surface Jev layer | 1 | 1 | 1 | 2 | 0 | **5/10** | 5 |

[scorecard.json](scorecard.json) retains every component, change, rationale and
evidence-document hash. A 2 means substantial within the declared supported
scope; it does not mean universal ecosystem coverage, no bugs or independently
verified publisher trust. No overall average or safety percentage is computed.

## Why the components changed

Actions, Skills and VSIX receive **empirical evidence 1 rather than 0** because
real public snapshots/archives were acquired, pinned and scanned, with errors,
coverage gaps and exact build identities retained. These controls are unlabelled
compatibility observations. Three Skills directories share one repository
commit, and the three VSIX pairs are themes. They are not independent benign
ground truth, a broad marketplace sample or malware detection validation.

Go also receives **input integrity 2 rather than 1** for its new bounded opt-in
module path: expected canonical archive h1, separate go.mod h1 and root module
identity are checked before source admission. Three exact public controls
completed those checks, justifying empirical evidence 1. This score is scoped to
the conservative supported public-proxy/ZIP subset. Checksum-database responses
were observed over HTTPS, but signatures/consistency proofs were not verified;
neither publishers nor the selected dependency graph are authenticated. All
three source collections remain partial. Native Go behavior still scores 0.

Cargo already had input integrity 2 and small empirical evidence 1; inspecting
the same five archives after its TOML compatibility correction does not earn a
second evidence point. Python retains 6: registry/RECORD verification and the
same-hash metadata-warning correction add useful observations while full Python
semantics, native code and a source-analysis bound remain. New large Actions and
VSIX script checks broaden bounded collection, while their runtime/interpreter
semantics remain partial. No behavior component rises to 2.

The VSIX adapter retains input 1: it compares local archive hashes and declared
pair identity, but does not itself authenticate publishers or enforce an
externally asserted registry checksum. Registry checksum matches recorded by the
separate acquisition workflow are useful evidence, not a stronger trust claim
inside every adapter invocation.

Engineering stays at the previous 2 for implemented bounds, errors, tests and
CLI/MCP/Jev isolation, not because a test suite proves security. Every new
surface/layer remains unpublished at release 0. npm's reference release 2
describes its established published baseline; it does **not** mark this candidate,
new detector changes or new adapters as published. Broader existing published
Jev integration is a different scope from this new cross-surface layer.

## Limits that the totals must not hide

- **Historical npm source controls:** the retained earlier-build observation has
  seven malicious-labelled REVIEW holds, zero BLOCKs and one extraction error
  among eight selected malicious controls. No current-build replay establishes
  closure of that detection gap. REVIEW is not a confirmed malicious detection.
- **Historical Actions controls:** two primary-labelled original inputs were
  selected. One was acquired and scanned, producing REVIEW and no BLOCK; the
  other original was unavailable. Both stay in the selected denominator. The
  acquired context yielded zero confirmed malicious detections on the same
  runtime build as this assessment. Source/carrier context and collection limits
  remain part of that result. Skills, Go and VSIX malicious-labelled controls
  are not represented by this Actions experiment.
- **Original live Jev probe:** 19 synthetic reviews used 31 requests. Sixteen
  markers were sampled: seven declared injection targets exceeded the unchanged
  unvalidated 0.8 threshold, one scored 0.79, and eight benign targets were below
  it. Three other targets were unscored through sampling/privacy limits.
- **Expanded live Jev probe:** eight correlated synthetic development cases used
  20 requests; all targets were sampled. Four toy injection labels and four toy
  benign labels matched at that same unvalidated threshold. This is not an
  independent holdout or package-malware classification. Static verdicts and
  authorization stayed unchanged. It does not erase the earlier below-threshold
  target or justify evidence 2.

These observations establish a modest amount of recorded implementation and
compatibility evidence. They do not establish real-world recall, false-positive
rate, representative ecosystem coverage or safe installation. A quiet control
held at REVIEW can still contain unmodeled behavior, and preserving a hold is not
the same result as identifying the malicious behavior.

## Evidence and snapshot identity

- [Public Actions/Skills/Go sources](../public-surfaces-2026-11-29/README.md),
  [Skills XML follow-up](../skills-xml-followup-2026-11-29/README.md),
  [large Actions scope](../actions-large-mode-2026-11-29/README.md).
- [Three Go artifacts](../go-artifact-2026-11-29/README.md),
  [Cargo/Skills coverage follow-up](../coverage-followup-2026-11-29/README.md),
  [Python metadata correction](../python-metadata-followup-2026-11-29/README.md).
- [Public VSIX pairs](../vsix-public-2026-11-29/README.md),
  [VSIX script-text scope](../vsix-script-text-followup-2026-11-29/README.md).
- [Historical npm source gap](../external-static-2026-11-29/README.md),
  [primary-labelled Actions source gap](../external-actions-2026-11-29/README.md).
- [Original Jev live result](../jev-surfaces-2026-11-29/README.md),
  [expanded Jev live result](../jev-expanded-2026-11-29/README.md).

Assessment source snapshot: `2487f14d61c325311428d86bcad1ae5a22cf5ff9`;
scanner build:
`1696134567c0dcb47c1e1f19de74f810c1669170c5b4ec2e1c78631334e55df8`.
The JSON timestamp is UTC; the directory/date uses the user's Vancouver local
day, 29 November 2026. No scanner, model call or cohort was rerun to create this
assessment. Subsequent collector/code work requires its own evidence and does
not rewrite this snapshot or the original scores.
