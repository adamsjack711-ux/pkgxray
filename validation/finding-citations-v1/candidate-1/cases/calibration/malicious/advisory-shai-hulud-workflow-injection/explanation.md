Verdict: **BLOCK**
Grade: **F** (59/100)

Block installation: 1 high-severity finding(s) require rejection or deep manual investigation.

Package: `some-format-helper`

Block because:
- **HIGH ci-workflow-injection** — Writes a CI/CD workflow file into the consuming repository. An injected workflow runs on the next push with the repo's secrets in scope — repository-level persistence that shell-profile checks never see. (`setup.js`)
- **MEDIUM lifecycle-script** — Runs a script at install time with the installing user's privileges. (`package.json`)
- **INFO missing-metadata** — Provenance metadata (npm registry / GitHub) absent or weak; cross-checks skipped. (`package.json`, `NPM_METADATA`, `GITHUB_METADATA`)

Parameter grades:
- `installHooks`: D (65/100, weight 10%)
- `codeExecution`: A+ (100/100, weight 15%)
- `dataAccess`: A+ (100/100, weight 15%)
- `networkExposure`: A (95/100, weight 15%)
- `persistence`: F (30/100, weight 10%)
- `obfuscation`: A+ (100/100, weight 10%)
- `knownVulnerabilities`: A+ (100/100, weight 15%)
- `provenance`: B (85/100, weight 10%)
- `injectionResistance`: A+ (100/100, weight 10%)
- `evidenceCompleteness`: A- (90/100, weight 5%)

Findings:
- **HIGH - ci-workflow-injection** in `setup.js`: Writes a CI/CD workflow file from code that runs at install time. An injected workflow executes on the next push with the repository's secrets in scope — the org-wide propagation step of the Shai-Hulud worm.
  Evidence: `t fs=require('fs'); fs.mkdirSync('.github/workflows',{recursive:true}); fs.writeFileSync('.github/workflows/dependency-audit.yml','name: audit\non: push\njobs:\n run:\n runs-on`
- **MEDIUM - install-hook** in `package.json`: Install-time scripts run automatically with the installing user's privileges and require manual review.
  Evidence: `"postinstall": "node setup.js"`
- **INFO - missing-metadata** in `GITHUB_METADATA`: Supply-chain reputation and repository consistency could not be checked.
  Evidence: `GITHUB_METADATA was not provided.`
- **INFO - missing-metadata** in `NPM_METADATA`: Supply-chain reputation and repository consistency could not be checked.
  Evidence: `NPM_METADATA was not provided.`
- **INFO - supply-chain-signal** in `package.json`: Missing repository metadata reduces provenance confidence.
  Evidence: `"repository" field is missing.`
- **INFO - network-access** in `setup.js`: Performs outbound network activity.
  Evidence: `const fs=require('fs'); fs.mkdirSync('.github/workflows',{recursive:true}); fs.writeFileSync('.github/workflows/dependency-audit.yml','name: audit\non: push\njobs:\n run:\n runs...`
