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

- Cursor IDE installed (record the exact version you test in the record above)
- An active internet connection (for remote MCP endpoint)
- A disposable/fresh workspace folder (to avoid conflicts with existing configs)
- No prior pkgxray configuration in the workspace

No API key is required. Jev is optional: leave `jevReview` and `jevGate` unset
for this setup test.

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
2. Open the MCP list. In the 3.29.x builds this is the **Customize** page in the
   sidebar; the Command Palette also has it as **Grok Build Settings: Tools &
   MCPs** (older builds: `Cursor Settings → MCP`).
3. **Record the exact settings path/label** in the version under test. Do not
   assume one — the label has moved between releases, which is why this table is
   filled in from the version actually tested.
4. **Enable the server.** A server that exists only in `.cursor/mcp.json` is
   discovered but starts **Disconnected**. Select **Configure pkgxray**, check
   that the source row names your folder and `.cursor/mcp.json`, then press
   **Enable pkgxray for <folder> source**. It connects on the next poll — no
   window reload needed.
   - Verified on Cursor 3.29.9: the entry was listed as disconnected until that
     button was pressed, then it turned Connected and the **Tools** section
     showed `audit_agent_extension_supply_chain` and
     `check_npm_package_metadata` under a `Reads / Allow all` group.
   - While it is disconnected the agent does not see the namespace at all. It
     answers with something like: "pkgxray is configured in `.cursor/mcp.json`
     but is not connected in this session, so its tools are not available to
     list."
   - If it stays disconnected, open the Output panel
     (`Ctrl/Cmd + Shift + U`) and pick **MCP Logs** to see the connection error.
   - Common issues: network blocking the domain, firewall, or the server left
     disabled on the Customize page.
   - Check the [official Cursor MCP docs](https://cursor.com/docs/mcp) for your
     version's configuration shape.

**Expected UI:** pkgxray should show as a remote/Streamable HTTP server with the URL `https://mcp.pkgxray.ca/mcp`

### Step 1.3: List available tools via agent

1. Open a new Agent chat: `Ctrl/Cmd + L` (or click the Agent icon in sidebar)
2. Ask: **"List all available MCP tools from pkgxray"**
3. Verify the agent responds with tool names. You should see at minimum:
   - `check_npm_package_metadata` — read-only registry/vulnerability lookup
   - `audit_agent_extension_supply_chain` — audits source you supply (no download)

4. **Record where the tool list appears:**
   - In the agent's response (text list)
   - In the tool-call UI card (if Cursor shows tool invocations)
   - Any permission/approval prompt that appears before tool use. Cursor asks
     for approval before running an MCP tool by default, so record whether the
     prompt appeared, what it said, and whether the arrow next to the tool name
     showed the arguments.

You can also read the same list without spending a prompt: **Customize →
Configure pkgxray → Tools**. On 3.29.9 the agent answered the question with
exactly `audit_agent_extension_supply_chain check_npm_package_metadata`.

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

The tool returns a structured verdict. **Record the full response** — it should
contain exactly these fields:

| Field | Expected for ms@2.1.3 | Notes |
|-------|----------------------|-------|
| `schemaVersion` | `1` | Report schema version |
| `packageName` / `version` | `"ms"` / `"2.1.3"` | Echoes the requested package |
| `verdict` | `"review"` | Lowercase; only `"review"` or `"block"`. No advisory found, and metadata alone can never be SAFE |
| `summary` | `"Metadata checks cannot establish package safety. Complete a source/artifact scan before installation."` | Human-readable reason (field is `summary`, not `reason`) |
| `checks.registry` | `"completed"` | npm registry metadata fetched |
| `checks.vulnerabilities` | `"completed"` | OSV advisory lookup answered |
| `checks.source` | `"not-performed"` | Metadata tool never reads package source |
| `checks.provenanceVerification` | `"not-performed"` | No provenance attestation checked |
| `checks.execution` | `"not-performed"` | Nothing downloaded or run |
| `metadata` | `{ "deprecated": false, "hasInstallScripts": false, "integrity": "sha512-…" }` | Registry facts. `integrity` is a string; do not compare the whole hash |
| `advisories` | `[]` | Empty: no OSV advisory for ms@2.1.3 |
| `advisoriesTruncated` | `false` | No advisory list truncation |
| `sources` | `["https://registry.npmjs.org/ms/2.1.3", "https://osv.dev/"]` | Exactly these two URLs |
| `installationApproved` | `false` | Always false for this tool |

**Key assertions to verify:**
- `installationApproved === false`
- `verdict === "review"` (lowercase, quoted; not `SAFE` and not `BLOCK`)
- `checks.source === "not-performed"`, `checks.provenanceVerification ===
  "not-performed"`, `checks.execution === "not-performed"`
- `checks.registry === "completed"` and `checks.vulnerabilities === "completed"`
- `advisories` is an empty array

**If `checks.registry` or `checks.vulnerabilities` is `"unavailable"`**
(timeout, upstream outage), record as **blocked test** — not a pass. An outage
means the test cannot complete. The statuses use only the values `"completed"`,
`"unavailable"` and `"not-performed"`.

> **Reference response** (captured from `https://mcp.pkgxray.ca/mcp` on
> 2026-12-02, so the shape above is verified against the deployed server):
>
> ```json
> {"schemaVersion":1,"packageName":"ms","version":"2.1.3","verdict":"review",
>  "summary":"Metadata checks cannot establish package safety. Complete a source/artifact scan before installation.",
>  "checks":{"registry":"completed","vulnerabilities":"completed","source":"not-performed",
>  "provenanceVerification":"not-performed","execution":"not-performed"},
>  "metadata":{"deprecated":false,"hasInstallScripts":false,"integrity":"sha512-6Flzu…"},
>  "advisories":[],"advisoriesTruncated":false,
>  "sources":["https://registry.npmjs.org/ms/2.1.3","https://osv.dev/"],
>  "installationApproved":false}
> ```

---

## Phase 3: Inspect how the review verdict is displayed to the user

### Step 3.1: Ask agent to explain the verdict

Ask:
> **"Show me the structured verdict from that call. Explain what installationApproved: false means, which checks completed or were not performed, and why the verdict is review rather than block — and why it is not an approval."**

### Step 3.2: Record the agent's presentation

**Record the following:**

1. **UI location** — Where does the verdict appear?
   - In the chat message as formatted text?
   - In a structured card/panel?
   - In a tooltip or expandable section?

2. **Wording** — Exact phrasing the agent uses for:
   - "review" vs "safe" vs "block"
   - "installationApproved: false"
   - Check status (registry ✓, vulnerabilities ✓, source ✗, provenance ✗, execution ✗)

3. **Distinction check** — Does the agent clearly communicate:
   - ✅ review = "incomplete evidence, human must decide"
   - ❌ NOT "the package is safe" or "approved"
   - ❌ NOT a malware/vulnerability finding (that would be BLOCK)

4. **Completeness** — Does the agent show all fields from the tool response, or summarize?

### Step 3.3: Test a package with a known advisory (optional but valuable)

Ask:
> **"Now check npm:event-stream@3.3.6 with the same tool. What's the verdict and why?"**

This version has a known advisory (GHSA-mh6f-8j2x-4483, the flatmap-stream
incident). The tool returns `verdict: "block"` whenever OSV reports a
non-withdrawn advisory, so BLOCK is the correct result here — do not record it
as a failure.

Expected response for `event-stream@3.3.6`:

| Field | Expected | Notes |
|-------|----------|-------|
| `verdict` | `"block"` | Any non-withdrawn OSV advisory blocks |
| `summary` | `"Known vulnerability advisories require review before installation."` | Block reason |
| `checks.vulnerabilities` | `"completed"` | OSV answered |
| `checks.registry` | `"unavailable"` | This version is no longer served by the npm registry (HTTP 404), so `metadata` is `null` |
| `metadata` | `null` | No registry metadata could be read |
| `advisories` | `[{"id":"GHSA-mh6f-8j2x-4483","url":"https://osv.dev/vulnerability/GHSA-mh6f-8j2x-4483"}]` | At least this advisory must be listed |
| `installationApproved` | `false` | Still never approves |

The BLOCK verdict comes from the advisory lookup, not the registry, so
`checks.registry: "unavailable"` does **not** make this a blocked test — the
verdict is still decisive.

**Record whether the agent:**
- Mentions the advisory (`GHSA-mh6f-8j2x-4483`) found
- Still shows `installationApproved: false`
- Explains that this is a vulnerability finding (BLOCK), not just "no artifact scanned" (review)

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
| Agent correctly explained the review verdict? | yes / no / partial |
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
| pkgxray shows "Disconnected" in MCP settings | Network blocks `pkgxray.ca` | Check firewall/corporate proxy; test the endpoint from a terminal with `curl -sS https://mcp.pkgxray.ca/mcp -H 'content-type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'` (a bare GET returns 405 by design) |
| Tool list empty or error | Cursor version mismatch, or the server is disabled | Enable it on the Customize page; check the [Cursor MCP docs](https://cursor.com/docs/mcp) for the config shape. A remote server uses `url`; `command` + `args` is the stdio shape |
| Agent says "tool not found" | MCP not fully initialized | Restart Cursor; wait for the connected status; try the `tools/list` request below |
| Need the connection detail | — | Open the Output panel (`Ctrl/Cmd + Shift + U`) and choose **MCP Logs**; it shows initialization errors and tool calls |
| Metadata query times out | Upstream registry/advisory API slow | Retry once; if persistent, mark test blocked |
| Agent claims package is "SAFE" | Agent hallucination / misreading | This is a test failure — record the exact wording |
| No tool invocation visible | Cursor UI hides tool calls | Check agent settings for "show tool calls" or similar |

---

## Version-specific notes (update after testing)

| Cursor Version | Config Shape | Tool List Location | Verdict Display | Notes |
|----------------|--------------|-------------------|-----------------|-------|
| 3.29.9 (Windows; the build Cursor now ships as "Grok Build") | `.cursor/mcp.json` with `url` only — no `command`/`args`, no API key | Customize → Configure pkgxray → Tools; the agent also returns both names | not tested yet | Phase 1 verified only. Project-scope servers are discovered but start **Disconnected**; they connect after "Enable pkgxray for <folder> source". Phases 2–4 still need a run. |

> **Maintainers:** When a human test completes, update this table and the main [coding-agents.md](../integrations/coding-agents.md#cursor) with any version-specific configuration changes.

---

## Related documentation

- [Coding-agent integrations overview](../integrations/coding-agents.md) — all agents, local guard, Hookshot enforcement
- [First-run session template](first-run-session.md) — generic template for any agent
- [Keyboard checklist](keyboard-checklist.md) — accessibility verification
- [MCP load report](../mcp-load-report.md) — public endpoint capacity and limits

---

**Remember:** Connecting the remote MCP does **not** automatically intercept installation commands. It provides advisory scan results only. For a pre-execution gate, use the [Hookshot integration](../../examples/hookshot/).
