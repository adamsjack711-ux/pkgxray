# Public cohort and metadata-fix follow-up

This stage added real public inputs for the previously fixture-only surfaces,
investigated a Cargo compatibility gap, and corrected Python wheel metadata
reporting. Inputs were pinned before scanning; failed/incomplete cases and prior
build identities remain in the evidence.

| Check | Completed result | Remaining coverage |
| --- | --- | --- |
| [Public Actions, Skills, Go](../public-surfaces-2026-11-29/README.md) | Nine captures scanned; nine REVIEW; no errors or high/critical findings | Collection incomplete for all three Actions and two Skills captures; Go behavior/graph unmodeled |
| [Public VSIX pairs](../vsix-public-2026-11-29/README.md) | Three update pairs scanned; six registry archive checksums matched; three REVIEW | All pairs incomplete; themes are a narrow sample |
| [Public Cargo controls](../cargo-public-2026-11-29/README.md) | Five checksums matched; four full artifact inspections; five REVIEW | memchr manifest held by conservative multiline-TOML restriction; runner exited nonzero |
| [Python metadata correction](../python-metadata-followup-2026-11-29/README.md) | Same eight wheel hashes; INFO warning eight → zero; eight REVIEW | Python semantics and one analysis-budget limit remain |

These are unlabelled controls. REVIEW is a hold, not a confirmed malicious
detection. Public source acquisition/scanner execution adds empirical evidence
but does not establish recall, false-positive rates, ecosystem representativeness
or safe installation. Skills share one repository commit; VSIX pairs are theme
extensions. The original VSIX CDN acquisition failure and identical-version retry
are retained. No selected case was replaced to improve outcomes.

The new metadata behavior was tested separately from the preserved older-build
public cohorts. On the integrated new build, **1,419 tests passed, five existing
tests skipped and zero failed**. Lint and the 88-case calibration gate passed.
All 30 synthetic surface fixtures still matched expected verdicts, including 14
BLOCK targets and 16 REVIEW holds. See [summary.json](summary.json) for totals,
hashes and build identity. Synthetic regression fixtures are not holdouts.

[Packed CLI/MCP smoke](packed-result.json) also passed on clean source
`f8571e18b7865ed78872cde5bec8d079d05145d8`. Source and packed build IDs matched,
all eleven new runtime modules shipped, seven CLI cases matched verdicts/exits,
and MCP redaction, Jev preview/static parity and disabled-live rejection passed.
The changed Python auditor correctly produces a different runtime/archive hash
from the earlier candidate. No package was published.

No target package, workflow, extension or skill was built, installed or executed.
The real public cohorts requested no Jev source uploads or live calls. The
[prior live synthetic Jev result](../jev-surfaces-2026-11-29/README.md), including
its below-threshold injection, remains unchanged. The
[historical malicious-source detection gap](../external-static-2026-11-29/README.md)
also remains unresolved. Independently labelled/adjudicated evaluation and
broader executable/native input coverage remain future work. The
[pre-test maturity scorecard](../scanner-maturity-2026-11-29/README.md) is retained
as a dated assessment rather than automatically increased for passing controls.
