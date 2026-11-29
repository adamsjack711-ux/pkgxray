# pkgxray documentation

The [top-level README](../README.md) is the project homepage — install, quick
start, and one reproducible verdict. This is the canonical detailed documentation
index. Everything deeper lives here.

Start with [agent setup](integrations/coding-agents.md), [your first scan](../README.md#first-scan),
or [why a popular package gets REVIEW](first-run.md).

## User guides

| Doc | What it covers |
|---|---|
| [testing-1.3.md](testing-1.3.md) | Historical 1.3 archive testing, local MCP setup, and feedback checklist |
| [compose.md](compose.md) | Experimental cross-package JavaScript tracing, bundled package checks, local MCP setup and migration |
| [architecture.md](architecture.md) | The analysis pipeline, the surfaces that share it, design principles, repo layout |
| [threat-model.md](threat-model.md) | What pkgxray defends against, the known blind spot, false-positive philosophy, the honest position on prompt injection |
| [mcp.md](mcp.md) | The MCP server, connect-time vetting of MCP servers (`pkgxray mcp`), and the per-call runtime gate (`pkgxray mcp-proxy`) |
| [mcp-registry.md](mcp-registry.md) | MCP Registry metadata, ownership, release verification, and manual publication checklist |
| [integrations/github-actions.md](integrations/github-actions.md) | Pull-request scans, scheduled rechecks, exact package scans, and the reusable GitHub Actions workflow |
| [integrations/coding-agents.md](integrations/coding-agents.md) | Codex, Claude Code, Cursor, Windsurf, generic MCP/command agents, and Hookshot enforcement |
| [integrations/jev.md](integrations/jev.md) | Experimental opt-in Jev advisory classification, source-upload preview, and limits |
| [enforced-install.md](enforced-install.md) | This checkout’s explicit approved-archive installation command and its boundaries |
| [comparison.md](comparison.md) | Dated capability comparisons and source notes |
| [configuration.md](configuration.md) | The `.pkgxray.json` policy file — schema, precedence, and the "tighten freely, loosen loudly" invariants |
| [reference.md](reference.md) | Severity policy, `recheck` monitoring, performance numbers, JSON output, browser extension, cache server |
| [upgrade-comparisons.md](upgrade-comparisons.md) | Fresh version-to-version finding changes, incomplete upgrade checks, and authored regression calibration |
| [benchmark.md](benchmark.md) | The calibration benchmark — how the 0-false-block claim is measured and regression-gated |

## Contracts & policies

| Doc | What it covers |
|---|---|
| [compatibility.md](compatibility.md) | The 1.0 compatibility contract: Stable / Experimental / opt-in surface tiers, versioning policy |
| [project-status.md](project-status.md) | Current supported, experimental, and planned work |
| [release.md](release.md) | Maintainer release, verification, and supported-release policy |
| [json-schema.md](json-schema.md) | The full `--format json` schema (`schemaVersion: 1`, additive-only) |
| [review-contract.md](review-contract.md) | Evidence-bound review guidance, mandatory holds, user decisions, and shared-scan boundaries |
| [canary-threat-model.md](canary-threat-model.md) | The threat model for the opt-in `pkgxray canary` execution surface |
| [../SECURITY.md](../SECURITY.md) | Reporting a vulnerability in pkgxray itself |
| [../CONTRIBUTING.md](../CONTRIBUTING.md) | Development, verdict-reporting, and pull-request guidance |
| [../CODE_OF_CONDUCT.md](../CODE_OF_CONDUCT.md) | Community participation standards |

## Background

| Doc | What it covers |
|---|---|
| [design.md](design.md) | Design principles and the reasoning behind them |
| [Maintainer materials](../maintainer/README.md) | Internal design notes, draft posts, and README guidance |
| [adoption.md](adoption.md) | The playbook for getting pkgxray exercised against real-world traffic |
