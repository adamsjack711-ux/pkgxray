Verdict: **REVIEW**
Grade: **C+** (79/100)

Manual review required: 1 medium-severity finding(s) or incomplete evidence prevent a safe verdict.

Package: `create-some-app`

Review because:
- **MEDIUM ci-workflow-injection** — Writes a CI/CD workflow file into the consuming repository. An injected workflow runs on the next push with the repo's secrets in scope — repository-level persistence that shell-profile checks never see. (`cli.js`)
- **INFO missing-metadata** — Provenance metadata (npm registry / GitHub) absent or weak; cross-checks skipped. (`package.json`, `NPM_METADATA`, `GITHUB_METADATA`)

Parameter grades:
- `installHooks`: A+ (100/100, weight 10%)
- `codeExecution`: A+ (100/100, weight 15%)
- `dataAccess`: A+ (100/100, weight 15%)
- `networkExposure`: A+ (100/100, weight 15%)
- `persistence`: D (65/100, weight 10%)
- `obfuscation`: A+ (100/100, weight 10%)
- `knownVulnerabilities`: A+ (100/100, weight 15%)
- `provenance`: B (85/100, weight 10%)
- `injectionResistance`: A+ (100/100, weight 10%)
- `evidenceCompleteness`: A- (90/100, weight 5%)

Findings:
- **MEDIUM - ci-workflow-injection** in `cli.js`: Writes a CI/CD workflow file. Legitimate for a project scaffolder invoked on purpose, but it is also how a compromised dependency persists into a repository and reaches its CI secrets — flagged for review.
  Evidence: `.join(target,'.github/workflows'),{recursive:true}); fs.writeFileSync(path.join(target,'.github/workflows/ci.yml'),'name: ci\non: [push]\njobs:\n test:\n runs-on: ubuntu-late`
- **INFO - missing-metadata** in `GITHUB_METADATA`: Supply-chain reputation and repository consistency could not be checked.
  Evidence: `GITHUB_METADATA was not provided.`
- **INFO - missing-metadata** in `NPM_METADATA`: Supply-chain reputation and repository consistency could not be checked.
  Evidence: `NPM_METADATA was not provided.`
- **INFO - supply-chain-signal** in `package.json`: Missing repository metadata reduces provenance confidence.
  Evidence: `"repository" field is missing.`
