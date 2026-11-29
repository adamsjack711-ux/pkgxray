# Distribution status — 2026-11-29

The working setup is the public no-key MCP endpoint, `https://mcp.pkgxray.ca/mcp`,
plus the local CLI/MCP for full archive scans. Public MCP checks supplied snippets
and npm metadata/advisories on Cloudflare; connecting it does not intercept installs.

| Destination | Actual status | Next requirement |
| --- | --- | --- |
| sbilly/awesome-security | [PR #872](https://github.com/sbilly/awesome-security/pull/872) open | Maintainer review |
| appcypher/awesome-mcp-servers | Prepared fork branch; GitHub rejected PR creation because upstream is archived | No submission possible while archived |
| punkpeye/awesome-remote-mcp-servers | [PR #6463](https://github.com/punkpeye/awesome-remote-mcp-servers/pull/6463) open; submission CI passed | Correct destination for the hosted endpoint; verified connector backlink included |
| punkpeye/awesome-mcp-servers | Not submitted | Separate source-server listing required; that Glama page currently returns 404 |
| sindresorhus/awesome-nodejs | Not submitted | Contribution rules require at least 100 stars; repository currently falls below that gate |
| Glama | [Existing public connector verified](https://glama.ai/mcp/connectors/io.github.adamsjack711-ux/pkgxray) | README now links to it; the separate source-server page returns 404 |
| PulseMCP | New submissions and changes are [temporarily paused](https://www.pulsemcp.com/submit) | Official Registry import is their recommended route; pkgxray already has a descriptor |
| Smithery | Directory remains, but its [CLI, accounts and API retired on October 31](https://www.smithery.ai/future) | Re-establish a current curated-listing path; do not use the retired publishing CLI |
| mcp.so | Current [submission form](https://mcp.so/submit?type=server) requires a $39 paid listing | No purchase made; a spending limit was not authorized |
| Claude Code / Cursor listings | Not submitted in this pass | Authenticated submission and platform-specific review; direct MCP setup is already documented |
| GitHub Actions Marketplace | [Published](https://github.com/marketplace/actions/pkgxray-package-security), tagged `v1`, and tested on three runners | Latest `v1.5.1` includes action.yml; the Action also has its own `action-v1.0.0` release and `v1` alias. npm latest is 1.5.1 |
| GitHub profile pin | Verified already pinned on the public profile | No change required |
| GitHub profile README | Updated | Agent-safety description and MCP setup link are live |

Broad HN/Reddit announcements remain behind actual human usability sessions.
The [30-second GIF](../demo/agent-safety-2026-11-29.gif) is a terminal transcript
replay of published 1.5.0 with an explicitly synthetic BLOCK fixture, not an agent
screen recording or a historical-malware catch claim.

Website: source changes merged in [PR #119](https://github.com/adamsjack711-ux/pkgxray/pull/119), synced to the deployment mirror, and deployed to production. Current deployment: `a67cdce5.pkgxray.pages.dev` (published 1.5.1 receipts). Production HTML and the SAFE receipt were checked after deployment.
