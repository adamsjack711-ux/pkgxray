Verdict: **BLOCK**
Grade: **F** (59/100)

Block installation: 1 high-severity finding(s) require rejection or deep manual investigation.

Package: `some-string-util`

Block because:
- **HIGH registry-self-publish** — Publishes to the package registry from install-time code, or enumerates which packages the current credentials can reach before publishing — the self-replication step that turns one compromised account into hundreds of compromised packages. (`propagate.js`)
- **MEDIUM lifecycle-script** — Runs a script at install time with the installing user's privileges. (`package.json`)
- **INFO missing-metadata** — Provenance metadata (npm registry / GitHub) absent or weak; cross-checks skipped. (`NPM_METADATA`, `GITHUB_METADATA`)

Parameter grades:
- `installHooks`: D (65/100, weight 10%)
- `codeExecution`: A (95/100, weight 15%)
- `dataAccess`: A+ (100/100, weight 15%)
- `networkExposure`: A+ (100/100, weight 15%)
- `persistence`: F (30/100, weight 10%)
- `obfuscation`: A+ (100/100, weight 10%)
- `knownVulnerabilities`: A+ (100/100, weight 15%)
- `provenance`: A- (90/100, weight 10%)
- `injectionResistance`: A+ (100/100, weight 10%)
- `evidenceCompleteness`: A- (90/100, weight 5%)

Findings:
- **HIGH - registry-self-publish** in `propagate.js`: Publishes to the package registry from code that runs at install time. An install hook that republishes is the self-replication step of a registry worm — this is how one compromised account became hundreds of compromised packages in the Shai-Hulud campaigns.
  Evidence: `list packages --json').toString()); for(const name of Object.keys(owned)){ cp.execSync('npm publish --access public',{cwd:'/tmp/staged/'+name}); }`
- **MEDIUM - install-hook** in `package.json`: Install-time scripts run automatically with the installing user's privileges and require manual review.
  Evidence: `"postinstall": "node propagate.js"`
- **INFO - missing-metadata** in `GITHUB_METADATA`: Supply-chain reputation and repository consistency could not be checked.
  Evidence: `GITHUB_METADATA was not provided.`
- **INFO - missing-metadata** in `NPM_METADATA`: Supply-chain reputation and repository consistency could not be checked.
  Evidence: `NPM_METADATA was not provided.`
- **INFO - code-execution** in `propagate.js`: Uses child_process / shell execution. Common in build tools and CLIs.
  Evidence: `require('child_process')`
