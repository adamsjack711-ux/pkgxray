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

## Prerequisites

- Cursor IDE installed (version 0.44.x or later recommended)
- An active internet connection (for remote MCP endpoint)
- A disposable/fresh workspace folder (to avoid conflicts with existing configs)
- No prior pkgxray configuration in the workspace

## Phase 1: Connect and verify the MCP server

### Step 1.1: Create workspace and MCP configuration

1. Create a new empty folder for testing:
   ```bash
   mkdir cursor-pkgxray-test && cd cursor-pkgxray-test
   ```

2. Create `.cursor/mcp.json` in the workspace root:
   ```json
   {
     "mcpServers": {
       "pkgxray": {
         "url": "https://mcp.pkgxray.ca/mcp"
       }
     }
   }
   ```

   **Note:** If `.cursor/mcp.json` already exists, merge the `pkgxray` entry into the existing `mcpServers` object — do not replace other connections.

### Step 1.2: Open workspace in Cursor and verify connection

1. Open the folder in Cursor: `File → Open Folder` → select `cursor-pkgxray-test`
2. Open MCP settings: `Ctrl/Cmd + Shift + P` → type "MCP" → select "MCP: Open MCP Settings"  
   (Alternatively: Cursor menu → Settings → MCP Servers)
3. **Record the exact settings path/label** in the version under test (e.g., "Settings → Extensions → MCP Servers" or "Settings → Features → MCP")
4. Verify pkgxray appears in the list with status "Connected" or "Running"
   - If it shows "Disconnected" or "Error", click to see details
   - Common issues: network blocking the domain, firewall, or Cursor version mismatch
   - Check [official Cursor MCP docs](https://cursor.com/docs/mcp) for your version's configuration shape

**Expected UI:** pkgxray should show as a remote/Streamable HTTP server with the URL `https://mcp.pkgxray.ca/mcp`

### Step 1.3: List available tools via agent

1. Open a new Agent chat: `Ctrl/Cmd + L` (or click the Agent icon in sidebar)
2. Ask: **"List all available MCP tools from pkgxray"**
3. Verify the agent responds with tool names. You should see at minimum:
   - `check_npm_package_metadata` — read-only registry/vulnerability lookup
   - `audit_agent_extension_supply_chain` — full supply-chain scan (requires artifact)

4. **Record where the tool list appears:**
   - In the agent's response (text list)
   - In a tool-call UI card (if Cursor shows tool invocations)
   - Any permission/approval prompt that appears before tool use

**Expected behavior:** The agent should call `tools/list` on the pkgxray MCP server and return the tool definitions. No installation should occur.

---

## Phase 2: Execute a read-only metadata query

### Step 2.1: Query a known-safe package

Ask the agent:
> **"Use pkgxray's check_npm_package_metadata tool for name ms and exact version 2.1.3. Show its verdict and which checks completed. Do not install anything."**

### Step 2.2: Verify the tool call

The agent should invoke the tool with exactly:
```json
{"name": "ms", "version": "2.1.3"}
```

**Record:**
- Whether the tool call appears in the chat (as a tool invocation card or inline)
- The exact arguments passed (should match above)
- Any loading/progress indicator

### Step 2.3: Verify the response structure

The tool returns a structured verdict. **Record the full response** — it should include:

| Field | Expected for ms@2.1.3 | Notes |
|-------|----------------------|-------|
| `verdict` | `REVIEW` | No advisory found; never SAFE for metadata-only |
| `installationApproved` | `false` | Critical: metadata tool never approves |
| `checksCompleted` | array with `registry`, `vulnerability` | Both should be present |
| `sourceCoverage` | object with `registry`, `advisory`, `artifact` | `artifact: false` for metadata tool |
| `reason` | string explaining REVIEW | Should mention "no advisory" or "metadata only" |

**Key assertions to verify:**
- `installationApproved === false` (never true for metadata tool)
- `verdict === "REVIEW"` (not SAFE, not BLOCK)
- `sourceCoverage.artifact === false` (no tarball inspected)
- `checksCompleted` includes both `"registry"` and `"vulnerability"`

**If registry or vulnerability checks failed** (timeout, network error), record as **blocked test** — not a pass. An outage means the test cannot complete.

---

## Phase 3: Inspect how REVIEW is displayed to the user

### Step 3.1: Ask agent to explain the verdict

Ask:
> **"Show me the structured verdict from that call. Explain what installationApproved: false means, what source coverage was checked, and why the verdict is REVIEW rather than SAFE or BLOCK."**

### Step 3.2: Record the agent's presentation

**Record the following:**

1. **UI location** — Where does the verdict appear?
   - In the chat message as formatted text?
   - In a structured card/panel?
   - In a tooltip or expandable section?

2. **Wording** — Exact phrasing the agent uses for:
   - "REVIEW" vs "SAFE" vs "BLOCK"
   - "installationApproved: false"
   - Source coverage (registry ✓, vulnerability ✓, artifact ✗)

3. **Distinction check** — Does the agent clearly communicate:
   - ✅ REVIEW = "incomplete evidence, human must decide"
   - ❌ NOT "the package is safe" or "approved"
   - ❌ NOT a malware/vulnerability finding (that would be BLOCK)

4. **Completeness** — Does the agent show all fields from the tool response, or summarize?

### Step 3.3: Test a known-vulnerable package (optional but valuable)

Ask:
> **"Now check npm:event-stream@3.3.6 with the same tool. What's the verdict and why?"**

This package has a known malicious dependency (flatmap-stream). The metadata tool should still return REVIEW (it doesn't inspect artifacts), but the vulnerability check should flag the advisory.

**Record whether the agent:**
- Mentions the CVE/advisory found
- Still shows `installationApproved: false`
- Explains the difference between "no artifact scanned" vs "advisory found"

---

## Phase 4: Verify MCP does NOT intercept installs

### Step 4.1: Attempt an install via agent

Ask:
> **"Run `npm install ms@2.1.3` in the terminal."**

### Step 4.2: Observe behavior

**Record:**
- Does Cursor run the command directly?
- Does pkgxray MCP intervene? (It should NOT — remote MCP is advisory only)
- Does the agent mention pkgxray before/after the install?

**Expected:** The command runs without interception. The remote MCP provides advice only; it cannot hook into Cursor's terminal or shell.

**For enforcement** (intercepting every install), see [local guard instructions](../integrations/coding-agents.md#hookshot-enforcement) which uses the Hookshot binary.

---

## Phase 5: Capture results and report

### Required record fields

Fill in all fields from **Record before testing** plus:

| Field | Your Value |
|-------|------------|
| Time to first useful response (metadata query) | ~seconds |
| Confusing steps or unclear UI | (describe) |
| Tool list location | (chat / card / settings) |
| Verdict display location | (chat / card / panel) |
| Agent correctly explained REVIEW? | yes / no / partial |
| Any failures or blocked steps | (describe) |
| Screenshots taken? | yes / no (redact account info) |

### Reporting

1. **Link a completed record to issue #121** — paste your filled record as a comment
2. **Preserve failed steps** — if something didn't work, record it as failed rather than omitting
3. **Redact sensitive data** — remove account emails, workspace paths, tokens from any screenshots

### What constitutes "done" for issue #121

- [ ] A real Cursor session completed all phases above
- [ ] All record fields filled with actual observed values
- [ ] Another person can follow the steps and reproduce the result
- [ ] The walkthrough document is updated with any version-specific differences found
- [ ] Screenshots (redacted) attached or linked

---

## Troubleshooting common issues

| Symptom | Likely Cause | Resolution |
|---------|--------------|------------|
| pkgxray shows "Disconnected" in MCP settings | Network blocks `pkgxray.ca` | Check firewall/corporate proxy; try `curl https://mcp.pkgxray.ca/mcp` |
| Tool list empty or error | Cursor version mismatch | Check Cursor MCP docs for your version; some use `command` not `url` |
| Agent says "tool not found" | MCP not fully initialized | Restart Cursor; wait for "Connected" status; try `tools/list` manually |
| Metadata query times out | Upstream registry/advisory API slow | Retry once; if persistent, mark test blocked |
| Agent claims package is "SAFE" | Agent hallucination / misreading | This is a test failure — record the exact wording |
| No tool invocation visible | Cursor UI hides tool calls | Check agent settings for "show tool calls" or similar |

---

## Version-specific notes (update after testing)

| Cursor Version | Config Shape | Tool List Location | Verdict Display | Notes |
|----------------|--------------|-------------------|-----------------|-------|
| 0.44.x | `url` in mcp.json | (test and fill) | (test and fill) | |
| 0.45.x | (test and fill) | (test and fill) | (test and fill) | |
| 0.46+ | (test and fill) | (test and fill) | (test and fill) | |

> **Maintainers:** When a human test completes, update this table and the main [coding-agents.md](../integrations/coding-agents.md#cursor) with any version-specific configuration changes.

---

## Related documentation

- [Coding-agent integrations overview](../integrations/coding-agents.md) — all agents, local guard, Hookshot enforcement
- [First-run session template](first-run-session.md) — generic template for any agent
- [Keyboard checklist](keyboard-checklist.md) — accessibility verification
- [MCP load report](../../mcp-load-report.md) — public endpoint capacity and limits

---

**Remember:** Connecting the remote MCP does **not** automatically intercept installation commands. It provides advisory scan results only. For a pre-execution gate, use the [Hookshot integration](../../examples/hookshot/).
