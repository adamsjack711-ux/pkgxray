<p align="center"><img src="docs/pkgxray-readme-hero.png" alt="pkg x-ray, written in static ASCII lettering over a dim character field" width="820"></p>

<h1 align="center">A pre-install firewall for AI coding agents.</h1>

Check packages before your agent installs them. Get a SAFE, REVIEW, or BLOCK
verdict with cited evidence. The local guard can enforce installs of checked
archives; adding an MCP tool alone does not intercept every install.

## Connect your agent

Public MCP: **`https://mcp.pkgxray.ca/mcp`**. Streamable HTTP, no API key.
Add the URL as a remote MCP server in Claude Code or Cursor.
[Client setup and local enforcement](docs/integrations/coding-agents.md).

The hosted endpoint checks supplied snippets and npm metadata/advisories on
Cloudflare. It does not scan a complete archive or approve installation.
Submitted snippets leave your machine; do not send secrets.
For complete package scans, use the [local MCP server](docs/mcp.md).

## Try Jev free — live now

**Jev is live on the public MCP and free during public testing.** The maintainer covers the TypeSafe credits; no account, API key, payment details or paywall.
Connect to **`https://mcp.pkgxray.ca/mcp`** and request `audit_agent_extension_supply_chain` with `sourceFiles` and `jevReview: "live"` or `jevGate: true`. [Setup and example](services/public-mcp/README.md).
Jev is optional and experimental. Selected source excerpts and file names go to TypeSafe; remove secrets and share only permitted material. With the gate, high scores or unavailable reviews require REVIEW; low scores never clear static findings. Hosted scans do not approve installation.
The CLI gate from [PR #135](https://github.com/adamsjack711-ux/pkgxray/pull/135) is included in verified published 1.5.3. Experimental local-surface Jev review remains advisory and never authorizes installation.

## First scan

Published CLI **1.5.3**, Node.js 18+ and network access:

```bash
npx --yes pkgxray@1.5.3 guard npm:ms@2.1.3
```

**Unpublished 1.6.0 candidate:** see the [local scan/platform matrix](docs/scan-surfaces.md#candidate-platform-and-interface-matrix) for new interfaces and limits. Published commands remain at 1.5.3; preparation is not release, accuracy or installation authority.

The candidate's Actions `--inspect-large-input-flows` mode separately admits
original physical roots up to 4 MiB to the bounded typed subset. The default
1 MiB typed limit stays unchanged; bundler loaders remain unsupported. Coverage
distinguishes cached module membership from new normal reads, so reusing staged
large files does not increase the normal read budget.
[Flags, counters and limits](docs/experimental/actions-large-input-flows.md).


## See it catch credential theft

Captured from the published **1.5.1** archive on **2026-11-29**:

| SAFE: `ms@2.1.3` | BLOCK: inert credential-theft fixture |
| --- | --- |
| Exit **0**; source and OSV checks completed | Exit **2**; credential access and outbound network findings |
| [Captured JSON](website/assets/evidence/ms-2.1.3-1.5.1.json) | [Captured JSON](website/assets/evidence/onboarding-block-1.5.1.json) |

The BLOCK example is synthetic source inspected as data, never executed.
[Reproduce the BLOCK demo](docs/reference.md#synthetic-block-example).
SAFE describes the checks completed; dependencies were not requested.

**Why does Express get REVIEW?** Express loads view engines by name in
`lib/view.js`. That is expected framework behavior, but pkgxray cannot resolve
the selected engine statically. Chalk also has unsupported flow semantics.
REVIEW asks for investigation; it is not a malware accusation.
[First-run results and limitations](docs/first-run.md).

## Scope and privacy

Default CLI source analysis runs locally; acquisition and advisory checks contact registries and OSV.
Static analysis cannot see runtime-fetched payloads.
MCP discovery and the runtime proxy can start the target server.

The published CLI's optional [Jev review](docs/integrations/jev.md) is experimental, off by default, requires your own TypeSafe key, uploads selected source excerpts, and is advisory.
The public MCP also offers the free hosted review and opt-in gate described above.
The maintainer has no commercial relationship with TypeSafe.

[Docs](docs/README.md) · [Reference](docs/reference.md) · [Glama connector](https://glama.ai/mcp/connectors/io.github.adamsjack711-ux/pkgxray) ·
[Threat model](docs/threat-model.md) · [Security](SECURITY.md) · [Website](https://pkgxray.ca)
[Signed npm dependency bundles (experimental)](docs/npm-bundles.md) · [GitHub Action](docs/integrations/github-actions.md)
[30-second demo (synthetic fixture, terminal replay)](docs/demo/agent-safety-2026-11-29.gif)
