# Distribution status — 2026-11-29

The working setup is the public no-key MCP endpoint, `https://mcp.pkgxray.ca/mcp`,
plus the local CLI/MCP for full archive scans. Public MCP checks supplied snippets
and npm metadata/advisories on Cloudflare; connecting it does not intercept installs.

| Destination | Actual status | Next requirement |
| --- | --- | --- |
| sbilly/awesome-security | [PR #872](https://github.com/sbilly/awesome-security/pull/872) open | Maintainer review |
| appcypher/awesome-mcp-servers | Prepared fork branch; GitHub rejected PR creation because upstream is archived | No submission possible while archived |
| punkpeye/awesome-mcp-servers | Not submitted | Contribution rules require a verified Glama listing backlink in the source project |
| sindresorhus/awesome-nodejs | Not submitted | Contribution rules require at least 100 stars; repository currently falls below that gate |
| Smithery, Glama, PulseMCP, mcp.so | Not submitted in this pass | Authenticated submission/account access and verified current listing requirements |
| Claude Code / Cursor listings | Not submitted in this pass | Authenticated submission and platform-specific review; direct MCP setup is already documented |
| GitHub Actions Marketplace | Root Action implemented; publication pending | Select the Marketplace option on an Action release and accept the developer agreement if required |
| GitHub profile pin | Not changed | Browser/UI access required; public GraphQL has no repository-pinning mutation |
| GitHub profile README | Updated | Agent-safety description and MCP setup link are live |

Broad HN/Reddit announcements remain behind actual human usability sessions.
The [30-second GIF](../demo/agent-safety-2026-11-29.gif) is a terminal transcript
replay of published 1.5.0 with an explicitly synthetic BLOCK fixture, not an agent
screen recording or a historical-malware catch claim.
