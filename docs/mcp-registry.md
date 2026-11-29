# MCP Registry

Status: `io.github.adamsjack711-ux/pkgxray` is listed at **1.5.0**,
verified against the live Registry on **2026-11-29** (published 2026-11-29).
Its package entry is `pkgxray@1.5.0`, with the hosted Streamable HTTP
endpoint `https://mcp.pkgxray.ca/mcp`. The Registry record, npm release and
hosted deployment are independent publication surfaces. npm **1.5.0** is now
published and its Registry descriptor is active and latest. The exact descriptor
and both version/latest lookup receipts are [recorded here](../validation/registry-1.5.0-2026-11-29/README.md).
The hosted endpoint provides bounded static source-evidence analysis and npm
metadata/advisory checks; it does not expose the complete local toolset or VM execution.
The Registry is still in
**preview, and it resets its data from time to time**. A live lookup can come
back empty, and then you have to **submit the entry again** with
`mcp-publisher publish`. See "Manual Registry publication" below. Setup that is
local or uses `npx` does not depend on the Registry at all.

## Prepared metadata

The source Registry descriptor now targets **1.5.1**. Publishing that future
entry remains separate; the status above records verified Registry **1.5.0**.

- Registry name: `io.github.adamsjack711-ux/pkgxray`
- npm package: `pkgxray`
- transports: local stdio and hosted Streamable HTTP
- hosted endpoint: `https://mcp.pkgxray.ca/mcp`
- launch contract: `pkgxray mcp-server`
- metadata: [`server.json`](../server.json)
- npm ownership marker: `package.json#mcpName`

The package entry in `server.json`, `package.json`, and the npm artifact must
use the same exact release version. Published `pkgxray@1.2.1` already carries `mcpName` and the
`mcp-server` launcher. The top-level Registry version normally matches that
release, but immutable Registry records require a fresh version even for an
icon change. Metadata-only updates use the next patch with a `-registry.N`
suffix: `1.2.2-registry.1` still installs `pkgxray@1.2.1`, sorts after the existing
`1.2.1` entry, and sorts before a future `1.2.2` release. The hosted protocol
continues reporting its underlying implementation version. This revision adds
the existing public website icon; it does not announce a new npm release.
See the Registry's [versioning rules](https://modelcontextprotocol.io/registry/versioning).

## Pre-release verification

1. For a package release, choose the next release version. For a Registry-only
   metadata update, use the metadata revision convention above.
2. For a package release, update `package.json`, `server.json.version`, and
   `server.json.packages[0].version` together. For metadata-only updates, preserve
   the published package version and change only the top-level Registry version.
3. Run the complete [release checklist](release.md).
4. Inspect `npm pack --dry-run`; confirm `server.json`, `bin/mcp-server.js`, and
   the `pkgxray` launcher are included.
5. Exercise both launch paths against the packed artifact:

   ```bash
   pkgxray-mcp
   pkgxray mcp-server
   ```

6. Send `initialize`, `tools/list`, and one inert evidence audit over stdio.
   Confirm the reported server version matches the package.
7. Confirm each tool you advertise has a title, a description, an input schema,
   and its read, destructive, idempotent, and open-world annotations.
8. Verify a lockfile inside `PKGXRAY_MCP_ALLOWED_ROOTS` succeeds, a path outside
   it fails, and a symlink cannot escape it.

## Package ownership verification

Publish the reviewed npm package with provenance first. Then verify:

```bash
npm view pkgxray@<VERSION> version mcpName --json
npx --yes --package pkgxray@<VERSION> pkgxray --version
```

The returned `mcpName` must be exactly
`io.github.adamsjack711-ux/pkgxray`. Publishing to npm needs three things: the maintainer's npm account, approval on
the protected release environment, and npm trusted publishing and provenance
already configured. None of those credentials belong in `server.json`.

## Manual Registry publication

The maintainer needs:

- a GitHub account that controls the `adamsjack711-ux` namespace;
- browser access for GitHub device authorization;
- a local installation of the official `mcp-publisher` CLI;
- the already-published npm release described above.

Using a reviewed checkout of the release tag:

```bash
brew install mcp-publisher
mcp-publisher --help
mcp-publisher login github
mcp-publisher publish
```

`login github` displays a one-time device code and asks the maintainer to
authorize it at `https://github.com/login/device`. Do not paste that code or the
saved Registry token into issues, CI logs, or source control.

Publication is a manual external write. It must be performed only after review;
this repository does not automate it.

## Post-publication verification

```bash
curl "https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.adamsjack711-ux/pkgxray"
```

Confirm:

- the returned name and Registry version match the reviewed `server.json`;
- the npm identifier and exact version are correct;
- the repository ID is `1276320499`;
- installation launches `pkgxray mcp-server`, not the audit CLI;
- the remote endpoint is `https://mcp.pkgxray.ca/mcp` and its type is
  `streamable-http`;
- a fresh client can initialize, list all intended tools, and remove the server
  without leaving a global package installation.

## Directory quality checks

MCPtry imports the Registry and evaluates the public endpoint's `tools/list`.
Every hosted-tool argument describes its purpose, accepted form, and limits.
The Registry icon is the existing `https://pkgxray.ca/assets/favicon.svg` asset.
Maintainer ownership was verified on MCPtry on 2026-11-09. Ranking and its
separate security-text grade are external observations, not security guarantees.
Registry import and endpoint checks can occur at different times, so verify the
[live breakdown](https://mcptry.com/servers/io.github.adamsjack711-ux/pkgxray)
after publishing instead of treating an expected score as an achieved one.

If package validation fails, first inspect the published npm artifact's
`mcpName`. If namespace authorization fails, repeat
`mcp-publisher login github` with the GitHub account that owns the namespace.
