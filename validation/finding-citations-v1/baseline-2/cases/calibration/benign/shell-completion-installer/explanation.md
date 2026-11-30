Verdict: **REVIEW**
Grade: **C+** (79/100)

Manual review required: 1 medium-severity finding(s) or incomplete evidence prevent a safe verdict.

Package: `clir`

Review because:
- **MEDIUM persistence** — Writes to a shell rc, crontab, launchagent, systemd unit, or Windows Run key. (`lib/completion.js`)
- **INFO missing-metadata** — Provenance metadata (npm registry / GitHub) absent or weak; cross-checks skipped. (`NPM_METADATA`, `GITHUB_METADATA`)

Parameter grades:
- `installHooks`: A+ (100/100, weight 10%)
- `codeExecution`: A+ (100/100, weight 15%)
- `dataAccess`: A+ (100/100, weight 15%)
- `networkExposure`: A+ (100/100, weight 15%)
- `persistence`: D (65/100, weight 10%)
- `obfuscation`: A+ (100/100, weight 10%)
- `knownVulnerabilities`: A+ (100/100, weight 15%)
- `provenance`: A- (90/100, weight 10%)
- `injectionResistance`: A+ (100/100, weight 10%)
- `evidenceCompleteness`: A- (90/100, weight 5%)

Findings:
- **MEDIUM - persistence** in `lib/completion.js`: References a shell rc file from a shell tab-completion installer (the documented `<tool> completion >> ~/.bashrc` idiom) — a user-invoked convenience rather than silent persistence, so surfaced for review rather than blocked.
  Evidence: `const fs = require('fs'); // Installation: clir completion >> ~/.bashrc (or ~/.zshrc) function install(){ const rc = process.env.HOME + '/.bashrc'; fs.ap`
- **INFO - missing-metadata** in `GITHUB_METADATA`: Supply-chain reputation and repository consistency could not be checked.
  Evidence: `GITHUB_METADATA was not provided.`
- **INFO - missing-metadata** in `NPM_METADATA`: Supply-chain reputation and repository consistency could not be checked.
  Evidence: `NPM_METADATA was not provided.`
