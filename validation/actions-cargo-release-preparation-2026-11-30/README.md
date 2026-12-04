# Local Actions/Cargo release preparation

The retained, tested scanner archive for source `6179fa532d368943ef2918cacec541db0bbe86c2` passed the existing [release archive precheck](archive-precheck.json). That policy requires exact archive SHA-256, a completed clean OSV check, no unexpected medium/high finding or override, and only the scanner's deliberately disabled self-source scan. It does not verify provenance signatures, publish an adapter, or establish the safety/accuracy of inspected projects.

Documentation checks passed 10 with one existing published-CLI smoke skipped. Local website generation/validation passed eight HTML pages and four historical calibration runs without changing generated files or deploying anything. The [aggregate](aggregate.json) retains log hashes. The separate [packed update/restoration receipt](../actions-input-flow-2026-11-30/packed-transition.json) covers five inert SDK cases on the recorded macOS ARM64 Node 26 host, using both exact retained archives; complete old reports/authorization reproduced after restoration.

Still pending: the actual supported OS/Node matrix and remote release dry run, a new release version and full-diff review, a reviewed signed tag/protected publication, published-byte/provenance verification and post-publication entrypoint checks. The candidate retains development version metadata; a locally repacked archive is not the existing published package. MCP Registry, website and hosted-service publication/operation remain separate under the [release policy](../../docs/release.md). No original malicious source, label or result is included here.

Actions and Cargo release maturity remains **0/2** and their totals remain **7/10**. These local checks prepare the release; they do not earn publication points or replace broader independent original-case evaluations.

The later [registry observation](registry-version-observation.json) reports
published version 1.5.3 while this candidate retains 1.5.1 metadata. Release-base
ancestry and intervening patches must be reconciled before selecting a new
release. The registry version alone does not prove publication of this assessed
expanded-layer runtime or transfer release points to it.
