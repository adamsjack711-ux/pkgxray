# Provisional implementation-maturity scores

These are qualitative engineering assessments before the new npm-style testing
stage. They are **not malware detection accuracy, safety probabilities, or an
independent security audit**. [Component values and evidence](scorecard.json)
make the arithmetic and judgment explicit.

Each tool receives 0–2 points in five equally weighted criteria: supported-input
identity/integrity, behavior coverage, empirical evidence, engineering/testing,
and release maturity. 0 means absent/unevidenced, 1 means partial/small evidence,
and 2 means substantial within the declared supported scope. A 2 in engineering
does not mean bug-free or independently audited.

| Assessed tool/layer | Input | Behavior | Evidence | Engineering | Release | Total |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| npm reference | 2 | 1 | 1 | 2 | 2 | **8/10** |
| Python wheels/source checks | 2 | 1 | 1 | 2 | 0 | **6/10** |
| GitHub Actions | 1 | 1 | 0 | 2 | 0 | **4/10** |
| Agent skills/plugins | 1 | 1 | 0 | 2 | 0 | **4/10** |
| Selected Cargo/Rust artifact path | 2 | 0 | 1 | 2 | 0 | **5/10** |
| Go inventory path | 1 | 0 | 0 | 2 | 0 | **3/10** |
| VSIX update adapter | 1 | 1 | 0 | 2 | 0 | **4/10** |
| New cross-surface Jev layer | 1 | 1 | 1 | 2 | 0 | **5/10** |

The combined Rust/Go adapter would be 4/10; splitting it exposes the stronger
Cargo integrity path and weaker Go artifact coverage. Shared Jev integration
has existing published experimental CLI/MCP support; scoring that broader layer
with release 1 gives 6/10. The new cross-surface adapters remain unpublished.

The npm reference score reflects implementation/delivery maturity. The recent
third-party source-only sample produced seven malicious-labeled REVIEW holds,
zero BLOCKs and one archive rejection. It does not establish strong measured
malware recall. Likewise, new benign-looking public controls are not certified
benign ground truth, and newly written fixtures are not independent holdouts.

Jev uses **prompt-injection labels**. Source that is malicious code without an
instruction targeting a reviewer is not automatically a Jev false negative.

Passing a regression gate or preserving installation holds does not earn an
accuracy score. Revisit these components after separately pinned, independently
adjudicated real cohorts and a reviewed release, with the prior assessment retained.
