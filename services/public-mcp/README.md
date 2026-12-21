# Public MCP

Endpoint: `https://mcp.pkgxray.ca/mcp` (Streamable HTTP, no account/API key).
This is a deliberately bounded public service, not the complete local MCP or
the experimental VM runner.

## Tools

- `audit_agent_extension_supply_chain`: static analysis of caller-supplied
  source, at most 16 files and 16 KiB including names. Uses the same pure engine
  as the browser extension. No package download or execution occurs.
  Optional `jevReview: "preview" | "live"` and `jevGate: true` use the shared
  Jev adapter. Live/gate requests upload selected source to TypeSafe using
  maintainer-funded test credits; no caller account or key is needed.
- `check_npm_package_metadata`: exact-version public npm metadata and OSV
  advisory lookup. It does not inspect tarballs, scan dependencies, or verify
  provenance. Missing upstream evidence is reported as unavailable.

Neither tool approves installation. Supplied snippets cannot establish that a
published artifact is safe. Use the local `guard_agent_extension_install` tool
for a complete artifact scan. VM execution, filesystem operations, caller-chosen
URLs, shell commands and user policy changes are not exposed here.

A hosted REVIEW includes a `nextCheck`. For supplied snippets it requests an
exact npm identity before recommending an artifact scan. After the metadata
tool confirms that identity, the report gives the local guard call with the
exact version as its argument. An unverified identity or held Jev review gets
its own next step. The guidance leaves the hosted verdict and install approval
unchanged.

## Free Jev testing — live now

Jev is available on this public endpoint using maintainer-funded TypeSafe
credits. No TypeSafe account, caller API key or payment setup is required.
Call `audit_agent_extension_supply_chain` with these arguments:

```json
{
  "sourceFiles": { "README.md": "Paste the text you want checked here." },
  "jevReview": "live"
}
```

Use `jevReview: "preview"` to inspect excerpt references without sending them
to TypeSafe. Use `jevGate: true` instead for an explicit decision gate: scores
>= 0.9 or an unavailable requested review require REVIEW. Low scores never
clear static findings. The threshold is experimental; bounded sampling can miss
attacks. Selected source text and file names are sent to TypeSafe on live/gate
requests, so remove secrets and submit only material you are permitted to share.
Hosted results never approve installation. Normal source and rate limits apply.

## Connect

Claude Code:

```bash
claude mcp add --transport http pkgxray https://mcp.pkgxray.ca/mcp
```

For clients supporting remote MCP configuration (Cursor can omit `type`):

```json
{"mcpServers":{"pkgxray":{"type":"http","url":"https://mcp.pkgxray.ca/mcp"}}}
```

Claude Code requires the explicit `type` for URL entries. Other clients provide
an Add remote MCP form. Choose Streamable HTTP and no authentication. The `/mcp` URL
is a protocol endpoint; opening it in a browser returns HTTP 405. `/health`
returns service information.

The health and MCP initialization versions identify the scanner built into that
deployment. They do not claim that the same version is published on npm.

Local alternative:

```json
{"mcpServers":{"pkgxray":{"command":"npx","args":["--yes","pkgxray","mcp-server"],"env":{"PKGXRAY_MCP_ALLOWED_ROOTS":"/absolute/path/to/project"}}}}
```

## Privacy and limits

Submitted source is processed on Cloudflare. Do not send real credentials or
private code without permission. The application does not intentionally log or
persist source bodies or reports. Cloudflare can retain request metadata.
Package identity is sent to npm and OSV for metadata checks. No user credentials
are forwarded. Responses are `no-store` and include explicit evidence gaps.

Requests are capped at 24 KiB and responses at 128 KiB. Inbound bodies have a
5-second deadline; upstream calls have a 6-second deadline and a 256 KiB bound.
Redirects are refused. JSON-RPC batching and compressed request bodies are not
supported. Only configured browser origins are accepted; native MCP clients
normally omit Origin. Tool annotations are descriptive, not security controls.

Cloudflare rate limit bindings apply 60 requests/minute and 10 valid scans/minute
per client IP, per Cloudflare location. They are approximate abuse controls;
shared IPs share limits. Jev also has a global daily provider-request limit
stored in D1. A review that cannot reserve a request does not contact TypeSafe;
an explicit Jev gate stays at REVIEW. Static scanning and Jev preview remain
available. Limits failing to initialize deny the corresponding operation.
Free Workers account limits may also interrupt or reject expensive analysis;
an interrupted request is never a safety result. This deployment does not create
a paid plan, containers, persistent storage or a VM service.

## Development and validation

```sh
npm ci --ignore-scripts
npm test
npm run types
npm run dry-run
npm run test:integration
npm run dev
node test/smoke.mjs http://127.0.0.1:8787/mcp
```

The build checks and reuses `browser-extension/auditor.browser.js`, including
the bundled parser's license. Node-only optional modules are unavailable.
The Worker imports neither the local MCP transport nor the VM backend.
The generated files and local dependencies are excluded from git.

The service package version must match the repository's scanner package version.
The build generates protocol, health and upstream user-agent version information
from it. `publishedCliVersion` in this service's `package.json` independently
controls the suggested local install command; advance it only after verifying
the npm release. The Worker reports scanner version 1.5.3 and verified npm
launcher version 1.6.3. Deployment and live
verification are recorded separately for this release. A future candidate may advance the
scanner while retaining the last independently verified published CLI. Building
locally changes no deployed service.

Use `npm run deploy` from the rollout branch to upload a verified Rust Worker
version. Verify and promote the reported version ID through Wrangler's
version deployment command. Run the public check after promotion:

```sh
node test/smoke.mjs https://mcp.pkgxray.ca/mcp
```

The smoke test uses inert supplied source and public package metadata. It never
executes those package samples. Rate-limit tests should be run sparingly and
separately from normal availability tests.

CI runs offline protocol tests and a real local Wrangler HTTP integration test.
The `public MCP live smoke` workflow checks the deployed endpoint and website
every six hours and can be dispatched manually. It sends four bounded scans
(two inert source fixtures and two public npm metadata queries), never executes
package code, and records check durations and failures in the Actions summary
and a JSON artifact retained for 14 days. Each exchange has a 15-second deadline
and a 256 KiB response cap. GitHub schedules are best effort, not an uptime SLA;
failures are surfaced through normal Actions status/notifications. Run it locally
with `npm run test:live`. Reports under `reports/` are ignored by git.

Rollback uses `wrangler rollback <previous-version-id>` after inspecting
`wrangler versions list`. The npm release and official Registry descriptor
have their own release and publication procedures.

## Rust static engine

The Worker can load the Rust scanner as a WebAssembly module. Build the
`engine-wasm` crate from the intended pkgxray-rs revision with
`cargo build --locked --release -p engine-wasm --target wasm32-unknown-unknown`.
Use the matching `wasm-bindgen` CLI with `--target web --no-typescript` to write
`engine_wasm.js` and `engine_wasm_bg.wasm` to one directory.

Set `PKGXRAY_HOSTED_WASM_DIR` to that directory for the build and Wrangler
commands. Run `npm run test:integration` against the local Worker before
uploading. The Worker reports `staticEngine.name` and the WASM SHA-256 at
`/health` so a deployment can be checked against the tested binary.

The upload command requires both binding files to match
[`production-engine.json`](production-engine.json), which records the Rust
source revision and generator version used for review. Use
`npm run deploy -- --dry-run` for a local bundle check. A normal upload creates
a Worker version without assigning it traffic. A JavaScript build remains
available for local development by omitting the variable.

The December 18 Rust production rollout used pkgxray-rs source `cf17507`.
The Worker version is `a049326e-e5b9-4c93-8c1b-556a3d803e82` and the
WASM SHA-256 is `31be03d419455ddae9be9ffd2fb62edf4fe6ffde6573fca2e9a8bdc114ed5ea5`.
The previous JavaScript version is `8388186b-14ae-4928-a3e5-8310919bc05a`.
If a rollback is needed, select that version explicitly and rerun the public
MCP smoke checks. The staging Worker used separate rate limits and no
production Jev credentials or usage database.

## Jev deployment and usage

Apply D1 migrations before uploading a Worker version with the Jev request
budget. If the migration or D1 binding is unavailable, paid reviews fail closed.
Then set `TYPESAFE_API_KEY` as a Worker secret, never as a checked-in variable:

```sh
wrangler d1 migrations apply pkgxray-jev-usage --remote
wrangler secret put TYPESAFE_API_KEY
```

`JEV_DAILY_REQUEST_LIMIT` defaults to 100 and is set explicitly in
`wrangler.jsonc`. It limits reservations across all callers and Worker instances
per UTC day. Each provider request reserves one slot before upload, including
requests that later time out or fail. A D1 error, missing migration or malformed
limit refuses the upload. This is a request count ceiling, not a dollar budget;
maintainers should also keep a provider-side spending cap.

On December 19, the additive migration was applied before Worker version
`dd8f96a2-1cb2-4f4a-86ee-285b98df5e69` was promoted. The version retains the
verified Rust WASM digest in `production-engine.json`. A pinned live review
completed and recorded one reservation; the 15-check public canary smoke
passed. The prior Rust Worker version `a049326e-e5b9-4c93-8c1b-556a3d803e82`
remains the explicit rollback target.

The `JEV_USAGE` D1 binding stores daily model-level counters and the global
reservation count. Read them
with the maintainer's authenticated Wrangler login:

```sh
wrangler d1 execute pkgxray-jev-usage --remote --json --command 'SELECT * FROM jev_usage_daily ORDER BY day DESC'
wrangler d1 execute pkgxray-jev-usage --remote --json --command 'SELECT * FROM jev_request_budget ORDER BY day DESC'
```

No source, file names, package labels, IPs or keys are stored in the ledger.
Token totals include only validated API usage returned to this service;
failed requests can consume unreported tokens. They do not represent account
balance or organization-wide spend. Read remaining credits in TypeSafe's console.
Preview makes no Jev request and does not increment counters. Accounting errors
set `usageRecorded: false` without discarding the security decision.

Gate threshold is 0.9: a high score or an unavailable requested review holds at
REVIEW, never installation approval. The gate cannot lower a static BLOCK.
See [Jev integration](../../docs/integrations/jev.md) for sampling limits.
