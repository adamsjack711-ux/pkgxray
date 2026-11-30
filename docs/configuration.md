# Configuration — `.pkgxray.json`

The Node-based CLI, MCP server, proxy, and install-hook integrations use the
shared `.pkgxray.json` loader for their supported policy settings. The browser
extension uses engine defaults on supplied evidence and does not read this file.
Different scan modes cover different evidence; a shared configuration file does
not make a metadata-only scan equivalent to a full source scan.

Guard applies policy before promotion. Incomplete source collection remains
REVIEW even under `allow-review` or a muted coverage finding; a matching pinned
artifact allowlist is an explicit override. Deep-scan failures remain REVIEW
unless the dependency is already BLOCK. Direct-dependency vulnerabilities cannot
be muted or allowed away. Unresolved direct dependencies and failed lookups remain
REVIEW under `allow-review`; a parent artifact allowlist cannot clear that gap.
`flow-analysis-gap` and `unsupported-behavior` also remain REVIEW under
`allow-review`, in both guard and evidence CLI decisions. They cannot be muted;
an explicit artifact allowlist can override them. Python modules receive
`unsupported-behavior` until Python behavioral analysis is available.

`allow-review` still permits ordinary review findings, including findings
downgraded in compiled output. The guard decision may become `allow` while the
report verdict remains `review`; this is an explicit operator policy choice, not
a new clean finding. Keep `safe-only`, `failOn: review` and
`scanErrorPolicy: fail-closed` when reviews must stop installation. In 1.3, an
eligible review held by `safe-only` can instead receive an explicit, bound
Proceed/Decline choice. See the [review contract](review-contract.md); mandatory
holds are not eligible for ordinary Proceed.

### Provenance verification

For npm artifacts, pkgxray attempts signature verification with the maintained
`sigstore` SDK bundled beside its Node/npm runtime. It never resolves a verifier
from the audited project's dependencies or installs one during a scan. If your
runtime does not supply a supported SDK, an operator can set
`PKGXRAY_SIGSTORE_MODULE` to an absolute path to a separately maintained
`sigstore` installation (version 3 or newer, compatible with the running Node).
That path is trusted executable code; it must not point inside an audited package.

Verification checks the Sigstore certificate chain, certificate transparency,
signature and signature transparency material using Sigstore's authenticated TUF
trust root. It also requires the certificate's GitHub Actions issuer and exact
workflow/ref identity to match the statement and declared repository, and binds
the statement's npm package name/version and strong digests to the downloaded
archive. The repository is read from the acquired archive's manifest, including
proxy-held archives, rather than supplied by the attestation. This is a
consistency check against package metadata, not an
independent publisher allowlist. Verified origin never offsets malicious findings.

`PKGXRAY_REQUIRE_PROVENANCE=1` makes authenticated, artifact-bound provenance a
requirement. Missing provenance, an unavailable verifier, or failed trust-root
access leaves the package on REVIEW; invalid provenance is BLOCK. These findings
cannot be muted or cleared by `allow-review` or an artifact allowlist. Proxy and
installer receipt checks also reject earlier approvals lacking verified provenance.
The requirement applies to every guard reference, so local/GitHub-only references
without npm provenance remain held in this mode. Unset it to use the ordinary
static-scanning policy. The verifier receives no operator tokens or Node loader
environment variables and has a bounded deadline and output budget.

Attestation parsing remains available without the SDK. Its result is explicitly
unverified and informational. Historical cached parse-only claims must be refreshed
before they can establish verification; cached `verified` flags are never trusted.

`.pkgxray.json` is distinct from `.pkgxray.lock`:

| File | Author | Holds |
|---|---|---|
| `.pkgxray.json` | you | **intent** — policy, allowlist, muted checks |
| `.pkgxray.lock` | pkgxray | **state** — computed verdicts, triage decisions, MCP pins |

## The governing rule: tighten freely, loosen loudly

- **Zero config uses fail-closed static-scanning defaults.** This is not a
  guarantee that a package is harmless. Requiring verified provenance and
  sandboxing MCP execution are explicit additional controls.
- You may make the policy **stricter** without limit.
- You may **loosen** it (allow a package, mute a check) only explicitly, and
  every loosening is printed in the report — never silent.

Two invariants are enforced in code, not by convention:

1. **An `allow` entry must be pinned** to `name@version` **and** a `sha256`. A
   bare name would blanket-trust every future version — exactly how a trojaned
   update gets in. Un-pinned allows are dropped with a warning.
2. **A published vulnerability can never be muted or allowed away.** OSV
   `known-vulnerability` findings always surface. You can vouch for a package's
   code; you cannot vouch away a CVE.

## Precedence

```
DEFAULTS  <  ./.pkgxray.json  <  ./.pkgxray.local.json  <  env vars  <  CLI flags
   (safe)      (committed,          (gitignored,            PKGXRAY_*
                team-shared)         personal)
```

`allow` and `mute` lists **concatenate** across layers (your local file *adds*
entries); scalar fields are replaced. The project file is found by walking up
from the working directory, so it applies to a whole repo/monorepo.

## Fields

| Field | Values | Default | Meaning |
|---|---|---|---|
| `policy` | `safe-only` \| `allow-review` | `safe-only` | Whether review-grade packages may be promoted. `allow-review` is a loosening and warns. |
| `failOn` | `block` \| `review` \| `never` | `review` | CI exit threshold. `review` fails the run (exit 3) on review, exit 2 on block. `block` only fails on block. `block` and `never` print a warning at startup. |
| `scanErrorPolicy` | `fail-closed` \| `fail-open` | `fail-closed` | What a scan that errors/times out maps to. Fail-closed → `review`, never silently safe. `fail-open` prints a warning at startup. The GitHub Action always runs fail-closed. |
| `allow[]` | see below | `[]` | Pinned per-artifact allowlist. |
| `mute[]` | see below | `[]` | Suppress specific check categories in scope. |
| `mcp` | see below | stricter defaults | The MCP-server view of the policy. |

### `allow[]` — pinned per-artifact allowlist

```json
{ "pkg": "left-pad@1.3.0", "sha256": "e0b0…", "reason": "reviewed 2026-07", "expires": "2026-10-01" }
```

- `pkg` **(required)** — `name@version` (scoped names ok: `@scope/x@2.0.0`).
- `sha256` **(required)** — the artifact digest you reviewed. The allow applies
  **only** when the scanned package's digest matches. A different version or
  different bytes → the allow does not apply and the package is scanned normally.
- `reason` — shown in the report.
- `expires` — ISO date; after it, the entry is ignored (and noted).

An allow forces the verdict to `safe` — **except** when a `known-vulnerability`
survives, in which case it is refused and the package still blocks.

### `mute[]` — suppress a check in scope

```json
{ "check": "lonely-maintainer", "scope": "@myorg/*", "files": "src/**", "reason": "internal registry" }
```

- `check` **(required)** — a finding category (e.g. `install-hook`,
  `lonely-maintainer`, `github-stale`, `npm-vs-github-divergence`). Cannot be
  `known-vulnerability`.
- `scope` — glob on the package name (default `*`).
- `files` — optional glob on the finding's file path.
- `reason` — shown in the report.

A muted finding is **kept visible** in the report (tagged `muted`) but excluded
from the verdict, and the report always prints `Config: N finding(s) muted…`.

### `mcp` — the agent-deployment view

The MCP server reads the **same** config, but an agent acts on the verdict
autonomously, so its defaults start stricter.

```json
{ "tools": ["audit", "recheck"], "policy": "safe-only", "packageScanFirst": true, "timeoutMs": 15000 }
```

- `tools` — which tools the server exposes (`null`/omitted = all).
- `packageScanFirst` — scan a server's package before connecting. On by default;
  disabling it warns loudly.
- `policy`, `timeoutMs` — as above, scoped to the MCP surface.

## How a surface integrates it

Every entrypoint does the same three things:

```js
const cfg = require("./config");

// 1. load once at startup
const { config, warnings } = cfg.loadConfig({ cwd });
warnings.forEach((w) => process.stderr.write(`pkgxray: ${w}\n`)); // loud

// 2. apply to each report before deciding
const adjusted = cfg.applyConfig(report, { config, packageName, version, sha256, evidence });

// 3. surface the effects + derive the exit code
report.lines.push(...cfg.renderConfigEffects(adjusted.configEffects));
process.exitCode = cfg.exitCodeForVerdict(adjusted.verdict, config);

// scan errors route through the config's fail policy, never a bare "safe":
catch (err) { verdict = cfg.verdictForScanError(config); }
```

See `.pkgxray.example.json` for a complete annotated example.

## Cache upstream destinations

The cache requires HTTPS and restricts every redirect to its configured upstream
origin. The default codeload origin also permits GitHub's `github.com` and
`objects.githubusercontent.com` HTTPS origins. IP literals and DNS answers must
be public addresses; the checked DNS answers are used directly by the socket.
Unexpected ports, URL credentials, scheme downgrades, and off-origin redirects
are rejected before their destinations are contacted.

For an explicitly trusted private mirror or local test server, supply
`--allow-private-upstream` together with `--upstream-github-api URL` and/or
`--upstream-codeload URL`. This permits private addresses and HTTP only at the
configured origins, never arbitrary redirect destinations. HTTP exposes any
client-supplied token on that connection, so use HTTPS for shared/private mirrors.

Authenticated metadata requests bypass disk storage and shared in-flight requests;
their responses use `Cache-Control: private, no-store`. Only anonymous metadata
populates `github/public-repos-v2`. Older `github/repos` metadata is no longer
read because it may contain responses fetched using another client's token.
Existing files are left on disk; operators can remove that old metadata directory
after upgrading. Tarball storage is unchanged.

## Experimental Compose analysis

Set `PKGXRAY_COMPOSE=1` in the local MCP operator environment to expose
`analyze_package_composition`; restrict input using `PKGXRAY_MCP_ALLOWED_ROOTS`.
Its `.pkgxray.json` tool key is `compose`. See [Compose setup and limits](compose.md).
