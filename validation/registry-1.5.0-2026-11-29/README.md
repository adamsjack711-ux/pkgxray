# MCP Registry 1.5.0 publication — 2026-11-29

Published the exact reviewed descriptor from tag **v1.5.0**, commit `45a14c0434b5354c56e27ef5c50987987ad598a1`, using official `mcp-publisher 1.8.9`. npm ownership/version were independently checked as `pkgxray@1.5.0` and `io.github.adamsjack711-ux/pkgxray` before publication.

The initial publish returned HTTP 401 because the cached Registry JWT had expired. Refreshed Registry authentication using the existing maintainer GitHub session through `MCP_GITHUB_TOKEN` in process memory, then published successfully. No token was printed, placed in arguments or added to the repository.

Registry publication timestamp: **2026-11-29T16:23:25.276111Z**. Status **active**, latest **true**. Both exact-version and latest lookups matched the entire reviewed descriptor: **2/2 checks**, zero failures or skips. The npm package/transport, `mcp-server` launcher, repository ID and hosted Streamable HTTP endpoint all match.

- [Reviewed descriptor](server.json)
- [Exact version response](1.5.0.json)
- [Latest response](latest.json)
- [Live Registry entry](https://registry.modelcontextprotocol.io/v0.1/servers/io.github.adamsjack711-ux%2Fpkgxray/versions/1.5.0)

Website and hosted MCP were already deployed and verified separately; see the [deployment record](../deployment-2026-11-29/README.md). This publication did not redeploy either service or republish npm. Source main has since prepared 1.5.1; that descriptor was preserved and was not submitted by this action.

Read-only reproduction:

```sh
curl --fail 'https://registry.modelcontextprotocol.io/v0.1/servers/io.github.adamsjack711-ux%2Fpkgxray/versions/1.5.0'
curl --fail 'https://registry.modelcontextprotocol.io/v0.1/servers/io.github.adamsjack711-ux%2Fpkgxray/versions/latest'
npm view pkgxray@1.5.0 version mcpName --json
```

A future publish uses a reviewed release-tag checkout and `mcp-publisher publish`, after authenticated namespace ownership and npm publication checks. Do not publish current main as an older version.
