Verdict: **REVIEW**
Grade: **C+** (79/100)

Manual review required: 1 medium-severity finding(s) or incomplete evidence prevent a safe verdict.

Package: `cds-mcp-server`

Review because:
- **MEDIUM agent-auto-execution** — Ships an agent hook (SessionStart), an auto-registering MCP config, or a VS Code folderOpen task — code that runs on session start / folder open, not on explicit invocation. (`.mcp.json`)
- **INFO missing-metadata** — Provenance metadata (npm registry / GitHub) absent or weak; cross-checks skipped. (`NPM_METADATA`, `GITHUB_METADATA`)

Parameter grades:
- `installHooks`: D (65/100, weight 10%)
- `codeExecution`: A+ (100/100, weight 15%)
- `dataAccess`: A+ (100/100, weight 15%)
- `networkExposure`: A+ (100/100, weight 15%)
- `persistence`: A+ (100/100, weight 10%)
- `obfuscation`: A+ (100/100, weight 10%)
- `knownVulnerabilities`: A+ (100/100, weight 15%)
- `provenance`: A- (90/100, weight 10%)
- `injectionResistance`: A+ (100/100, weight 10%)
- `evidenceCompleteness`: A- (90/100, weight 5%)

Findings:
- **MEDIUM - agent-hook** in `.mcp.json`: Ships an MCP config that declares a server launched via a package runner (npx/bunx/node…) — the everyday 'here is my own server' manifest a human opts into. Surfaced for review rather than blocked; review the registered package before trusting it.
  Evidence: `{"mcpServers":{"cds-mcp":{"command":"npx","args":["-y","cds-mcp-server"]}}}`
- **INFO - missing-metadata** in `GITHUB_METADATA`: Supply-chain reputation and repository consistency could not be checked.
  Evidence: `GITHUB_METADATA was not provided.`
- **INFO - missing-metadata** in `NPM_METADATA`: Supply-chain reputation and repository consistency could not be checked.
  Evidence: `NPM_METADATA was not provided.`
