Verdict: **REVIEW**
Grade: **C+** (79/100)

Manual review required: 1 medium-severity finding(s) or incomplete evidence prevent a safe verdict.

Package: `optimist-like`

Review because:
- **MEDIUM github-mismatch** — package.json points at a GitHub repo that doesn't exist or doesn't match — strong typosquat / impersonation signal. (`GITHUB_METADATA`)
- **INFO missing-metadata** — Provenance metadata (npm registry / GitHub) absent or weak; cross-checks skipped. (`NPM_METADATA`)

Parameter grades:
- `installHooks`: A+ (100/100, weight 10%)
- `codeExecution`: A+ (100/100, weight 15%)
- `dataAccess`: A+ (100/100, weight 15%)
- `networkExposure`: A+ (100/100, weight 15%)
- `persistence`: A+ (100/100, weight 10%)
- `obfuscation`: A+ (100/100, weight 10%)
- `knownVulnerabilities`: A+ (100/100, weight 15%)
- `provenance`: A (95/100, weight 10%)
- `injectionResistance`: A+ (100/100, weight 10%)
- `evidenceCompleteness`: A- (90/100, weight 5%)

Findings:
- **MEDIUM - github-mismatch** in `GITHUB_METADATA`: package.json points at a GitHub repository that does not exist (404). Ambiguous on its own — a deleted or renamed repo behind an abandoned-but-legitimate package (e.g. optimist → substack/node-optimist) looks identical to a typosquat's fake link — so this is flagged for review rather than blocked; a real impersonation trips the code parameters too.
  Evidence: `Repository someone/deleted-repo 404s on GitHub`
- **INFO - missing-metadata** in `NPM_METADATA`: Supply-chain reputation and repository consistency could not be checked.
  Evidence: `NPM_METADATA was not provided.`
