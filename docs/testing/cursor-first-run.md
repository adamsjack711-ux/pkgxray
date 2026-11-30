# Cursor first-run walkthrough — ready for a human test

Status: **prepared, not verified in Cursor**. Cursor is not installed on the
maintainer test machine. Do not describe these steps as a completed client test
or close issue #121 until a real Cursor session fills in the record below.

## Record before testing

- Date/time and time zone:
- Cursor version/build (Help → About or the application's About screen):
- Operating system/version:
- pkgxray endpoint: `https://mcp.pkgxray.ca/mcp`
- Result: not run / completed / blocked:

## Connect and find the tools

1. Open a disposable workspace. Add this to its `.cursor/mcp.json`, merging with
   any existing `mcpServers` object instead of replacing other connections:

   ```json
   {"mcpServers":{"pkgxray":{"url":"https://mcp.pkgxray.ca/mcp"}}}
   ```

2. Open Cursor's MCP settings. Record the exact settings path/label in the
   version under test and whether pkgxray is connected. If the version uses a
   different configuration shape, record it and update this walkthrough after
   checking the [official Cursor MCP docs](https://cursor.com/docs/mcp).
3. In an agent chat, ask it to list pkgxray's tools. Verify that
   `check_npm_package_metadata` and `audit_agent_extension_supply_chain` appear.
   Record where the tool list and any permission prompt appear.

## Make one read-only metadata query

Ask: “Use pkgxray's check_npm_package_metadata tool for name ms and exact version
2.1.3. Show its verdict and which checks completed. Do not install anything.”

Verify the actual call uses `{"name":"ms","version":"2.1.3"}`. Record whether
registry and vulnerability checks completed; an outage is a blocked test, not a
pass. This tool returns REVIEW when it finds no advisory because it has not
inspected an artifact. It never approves installation.

## Inspect how REVIEW is shown

Ask the agent to show the structured verdict, `installationApproved: false`,
source coverage, and the reason for REVIEW. Record the UI location and wording;
check that the agent distinguishes incomplete evidence from a malware finding.
Do not accept an agent's statement that the package is approved.

No API key is required. Jev is optional: leave `jevReview` and `jevGate` unset
for this setup test. Connecting MCP does not intercept every install command.
For enforcement, follow the [local guard instructions](../integrations/coding-agents.md).

## Capture the result safely

Record approximate time to first useful response, confusing steps, and any
reproduction steps for failures. Redact account/workspace information, tokens
and private source from screenshots. Link a completed record to #121; preserve
failed steps as failed rather than silently omitting them.
