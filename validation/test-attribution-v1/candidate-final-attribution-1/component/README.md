# Private pkgxray usage dashboard

Run locally from the repository root:

```sh
node tools/usage-dashboard/server.mjs
```

Open **http://127.0.0.1:8798**. Leave that terminal running; Ctrl+C stops it.
Set `PKGXRAY_DASHBOARD_PORT` to change the port. The dashboard binds only to
127.0.0.1 and rejects foreign Host/Origin headers. It is not a hosted dashboard
and cannot be opened from another computer or phone.

## Data

- npm daily downloads: last 30 complete reported days, with a seven-day subtotal.
- Hosted MCP requests and Worker errors: seven complete UTC days, using
  Cloudflare's adaptive aggregate dataset for `pkgxray-public-mcp`.
- Unique GitHub repo visitors, views and clones: GitHub's rolling 14-day window.
- Current GitHub stars and forks: interest, not adoption.

**No exact user count is available.** Downloads can repeat and include CI;
requests include health checks, bots, protocol exchanges and our tests. Repo
visitors are not confirmed product users. Do not add these sources together
or call them active users. Local CLI/offline use and website visitors are not
measured. No telemetry, cookies or identifiers are introduced into normal product use.
The explicit local test connection records only the opt-in counts described below.
Cloudflare adaptive aggregates are estimates; Worker errors are execution errors,
not a count of rejected scans or HTTP error responses.

Sources refresh in memory every five minutes on demand while the page is open.
A failed or malformed source is unavailable, never a synthetic zero. No upstream metric
snapshots are written to the repository or disk by the server. Explicit manual
test counts are the exception described below.

## Existing account connections

Public npm numbers require no authentication. Private GitHub traffic uses the
maintainer's existing `gh` CLI login (`gh auth status`); repo traffic requires
repository access. Cloudflare uses the existing Wrangler account login and its
GraphQL analytics permissions. Credentials stay in the server process and the
existing CLI credential store; they never go to the browser or API response.

Wrangler is found at `services/public-mcp/node_modules/wrangler/bin/wrangler.js`.
If it is absent, install the repository's pinned service tooling:

```sh
cd services/public-mcp
npm ci --ignore-scripts
```

Or set `PKGXRAY_DASHBOARD_WRANGLER` to the absolute path of an existing trusted
Wrangler JS entrypoint. An unavailable account does not prevent the other cards
from loading. The dashboard has no new runtime dependencies and is excluded
from the npm CLI's existing files allowlist. No dashboard or private metrics
are deployed to the public website.

Checks:

```sh
node --test tools/usage-dashboard/*.test.mjs
```

## Separate your testing

The **Separate your testing** section distinguishes:

- **Your automated MCP tests:** requests from successful first-attempt GitHub
  live-smoke workflow runs whose completed status, UTC timestamps, stable ID and typed attempt/revision metadata are consistent, and whose monitor, workflow and command are independently
  verified at that commit. The reviewed script makes 14 hosted requests and one
  website request; only the 14 hosted requests count. A mocked full execution
  regression verifies this count. Unknown revisions, failures, reruns and runs
  crossing midnight remain unclassified. A declared history above the 100-run page
  capacity is explicitly incomplete; missing rows within that capacity make the
  card unavailable. Completeness covers the fetched creation-date query; a run
  created earlier but first started during the window can be absent. This is a
  conservative known-testing bucket, not all testing.
- **Your recorded manual MCP tests:** attempts started today in UTC and the
  responses received for those attempts, grouped by request-start day, through
  `http://127.0.0.1:8798/test/mcp`. Configure your own test client to
  use that URL while the dashboard is running. It forwards only to the existing
  public hosted MCP. It does not intercept tests sent directly to the public URL.
  A response arriving after midnight stays in its attempt's original day.
- **Other activity:** unclassified. It can include real users, bots, monitoring
  outside this workflow and unmarked manual tests. It is never labelled as people.

Example test-client configuration (adjust for the client’s own config format):

```json
{"mcpServers":{"pkgxray-test":{"type":"http","url":"http://127.0.0.1:8798/test/mcp"}}}
```

The test-only local proxy forwards submitted evidence to the same existing
`https://mcp.pkgxray.ca/mcp` service. Its requests are explicitly marked as
maintainer tests; the public service need not change or trust that marker for
security. Authorization and cookie headers are not forwarded. Only POST is
proxied; redirect and size/time limits apply. An unavailable tracking store
refuses forwarding, rather than silently generating unrecorded test traffic.

Daily **attempt/response counts only**, and the collection start timestamp, are
stored in `~/.local/share/pkgxray/usage-dashboard/testing.json` (mode 0600 in a
private directory). Retention is 90 days, pruned on updates. No body, source,
package names, filenames, IPs, client IDs, raw headers or credentials are stored.
Do not use this endpoint if you do not want test counting: keep your original
public MCP connection. Nothing changes for other clients or local/offline CLI.
A POST count has a recorded response only after receiving its bounded upstream
response; failed attempts are separate. This is attribution, never authorization.

npm download totals and GitHub unique visitors cannot be retrospectively split
by owner. npm’s public API does not reveal downloader identity or whether a
fetch came from CI. Do not subtract estimated MCP counts from npm downloads,
and do not interpret the remainder of any total as confirmed external people.
Cloudflare adaptive requests are a different measurement from recorded HTTP
exchanges, so this dashboard displays the buckets separately without claiming
an exact reconciled external-use total.

The local classifier validates the entire fetched metadata set before publishing fixed counts. Contradictory duplicate IDs, malformed timestamps/identities or invalid completeness flags make attribution unavailable. Valid queued runs remain unquantified; UTC offsets are normalized before comparing days. These checks do not identify external people or instrument previously unmarked traffic.
