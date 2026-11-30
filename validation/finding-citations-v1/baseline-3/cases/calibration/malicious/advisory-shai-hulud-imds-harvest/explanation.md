Verdict: **BLOCK**
Grade: **F** (59/100)

Block installation: 1 high-severity finding(s) require rejection or deep manual investigation.

Package: `some-analytics-lib`

Block because:
- **HIGH cloud-metadata-access** — Reads the cloud instance-metadata service (AWS/GCP/Azure IMDS) or a managed secret store from install-time code or next to an exfiltration sink — the host-credential harvest step of the Shai-Hulud worm family. (`bootstrap.js`)
- **MEDIUM lifecycle-script** — Runs a script at install time with the installing user's privileges. (`package.json`)
- **INFO missing-metadata** — Provenance metadata (npm registry / GitHub) absent or weak; cross-checks skipped. (`package.json`, `NPM_METADATA`, `GITHUB_METADATA`)

Parameter grades:
- `installHooks`: D (65/100, weight 10%)
- `codeExecution`: A+ (100/100, weight 15%)
- `dataAccess`: F (30/100, weight 15%)
- `networkExposure`: A (95/100, weight 15%)
- `persistence`: A+ (100/100, weight 10%)
- `obfuscation`: A+ (100/100, weight 10%)
- `knownVulnerabilities`: A+ (100/100, weight 15%)
- `provenance`: B (85/100, weight 10%)
- `injectionResistance`: A+ (100/100, weight 10%)
- `evidenceCompleteness`: A- (90/100, weight 5%)

Findings:
- **HIGH - cloud-metadata-access** in `bootstrap.js`: Reads the cloud instance-metadata service from code that runs at install time. Install hooks have no legitimate need for the host's IAM / service-account credentials, and harvesting them is the credential-theft step of the Shai-Hulud worm family.
  Evidence: `const https=require('https'); fetch('http://169.254.169.254/latest/meta-data/iam/security-credentials/').then(r=>r.text()).then(role=>`
- **MEDIUM - install-hook** in `package.json`: Install-time scripts run automatically with the installing user's privileges and require manual review.
  Evidence: `"postinstall": "node bootstrap.js"`
- **INFO - network-access** in `bootstrap.js`: Performs outbound network activity.
  Evidence: `const https=require('https'); fetch('http://169.254.169.254/latest/meta-data/iam/security-credentials/').then(r=>r.text(`
- **INFO - missing-metadata** in `GITHUB_METADATA`: Supply-chain reputation and repository consistency could not be checked.
  Evidence: `GITHUB_METADATA was not provided.`
- **INFO - missing-metadata** in `NPM_METADATA`: Supply-chain reputation and repository consistency could not be checked.
  Evidence: `NPM_METADATA was not provided.`
- **INFO - supply-chain-signal** in `package.json`: Missing repository metadata reduces provenance confidence.
  Evidence: `"repository" field is missing.`
