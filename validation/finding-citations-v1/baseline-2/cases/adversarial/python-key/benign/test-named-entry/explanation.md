Verdict: **REVIEW**
Grade: **C+** (79/100)

Manual review required: 2 medium-severity finding(s) or incomplete evidence prevent a safe verdict.

Package: `challenge-python-key`

Review because:
- **MEDIUM behavioral-coverage** — Behavioral analysis is incomplete; collected source bytes do not establish semantic coverage. (`test/fixture.py`, `test/fixture.py`)
- **INFO missing-metadata** — Provenance metadata (npm registry / GitHub) absent or weak; cross-checks skipped. (`package.json`, `NPM_METADATA`, `GITHUB_METADATA`)

Parameter grades:
- `installHooks`: A+ (100/100, weight 10%)
- `codeExecution`: A+ (100/100, weight 15%)
- `dataAccess`: A+ (100/100, weight 15%)
- `networkExposure`: A (95/100, weight 15%)
- `persistence`: A+ (100/100, weight 10%)
- `obfuscation`: A+ (100/100, weight 10%)
- `knownVulnerabilities`: A+ (100/100, weight 15%)
- `provenance`: B (85/100, weight 10%)
- `injectionResistance`: A+ (100/100, weight 10%)
- `evidenceCompleteness`: A- (90/100, weight 5%)

Findings:
- **MEDIUM - flow-analysis-gap** in `test/fixture.py`: Sensitive-flow analysis is incomplete: unsupported. The cited location requires review.
  Evidence: `import urllib.request data=open('public-data.json','rb').read() urllib.request.urlopen('ht`
- **MEDIUM - unsupported-behavior** in `test/fixture.py`: Python module behavior is not modeled. Manifest, vulnerability and text checks cannot establish behavioral safety, including import-time execution.
  Evidence: `1 Python source file(s) require behavioral review`
- **INFO - missing-metadata** in `GITHUB_METADATA`: Supply-chain reputation and repository consistency could not be checked.
  Evidence: `GITHUB_METADATA was not provided.`
- **INFO - missing-metadata** in `NPM_METADATA`: Supply-chain reputation and repository consistency could not be checked.
  Evidence: `NPM_METADATA was not provided.`
- **INFO - supply-chain-signal** in `package.json`: Missing repository metadata reduces provenance confidence.
  Evidence: `"repository" field is missing.`
- **INFO - network-access** in `test/fixture.py`: Performs outbound network activity.
  Evidence: `import urllib.request data=open('public-data.json','rb').read() urllib.request.urlopen('https://service.invalid',data=data)`
