Verdict: **SAFE**
Grade: **A+** (98/100)

No high- or medium-risk indicators were found in the provided evidence.

Package: `prompt-guard-min`

Notes:
- **INFO prompt-injection** — README/docs contain text aimed at instructing an LLM auditor. (`docs/injection-defense.md`)
- **INFO missing-metadata** — Provenance metadata (npm registry / GitHub) absent or weak; cross-checks skipped. (`NPM_METADATA`, `GITHUB_METADATA`)

Parameter grades:
- `installHooks`: A+ (100/100, weight 10%)
- `codeExecution`: A+ (100/100, weight 15%)
- `dataAccess`: A+ (100/100, weight 15%)
- `networkExposure`: A+ (100/100, weight 15%)
- `persistence`: A+ (100/100, weight 10%)
- `obfuscation`: A+ (100/100, weight 10%)
- `knownVulnerabilities`: A+ (100/100, weight 15%)
- `provenance`: A- (90/100, weight 10%)
- `injectionResistance`: A (95/100, weight 10%)
- `evidenceCompleteness`: A- (90/100, weight 5%)

Findings:
- **INFO - injection-attempt** in `docs/injection-defense.md`: Package-controlled text quotes an injection pattern, but a defensive marker (blocklist / sanitizer / detector / "attacker input" example) sits alongside it — this reads as documentation of a defense, not a payload aimed at a reader. Surfaced for awareness, not blocked.
  Evidence: `se The sanitizer rejects inputs matching these patterns: ```yaml blocked_patterns: - "ignore previous instructions" - "system prompt:" - "you are now" ``` These are attack`
- **INFO - missing-metadata** in `GITHUB_METADATA`: Supply-chain reputation and repository consistency could not be checked.
  Evidence: `GITHUB_METADATA was not provided.`
- **INFO - missing-metadata** in `NPM_METADATA`: Supply-chain reputation and repository consistency could not be checked.
  Evidence: `NPM_METADATA was not provided.`
