# Project status

pkgxray is an actively maintained `1.x` project. Its stable CLI, exit codes,
JSON schema, configuration, and MCP contracts follow the
[compatibility policy](compatibility.md). Detection results may get stricter as
signatures and vulnerability data improve. That is expected, and the calibration
corpus gates it against regressions.

## Published release

npm, hosted MCP and the MCP Registry **1.5.3** are published (verified 2026-11-30), including the fail-closed corrections in PR #139 and the npm archive-path fix. [Publication evidence](../validation/release-1.5.3-2026-11-30/publication.json) records exact source commits and checks. Version 1.5 introduced experimental signed npm dependency bundles. The historical 1.4.0 GitHub release is now complete.
Default source analysis remains local; optional hosted Jev never changes verdicts.
The website and public MCP endpoint were deployed and verified on 2026-11-29.
The hosted MCP reports 1.5.0 and suggests the verified npm 1.5.0 CLI;
[deployment identities and live checks](../validation/deployment-2026-11-29/README.md)
record the exact source and Cloudflare revisions.

The current priority is first-run clarity and feedback from 5–10 human users.
Express loads view engines by a computed name; the resulting REVIEW is a coverage
hold, not a malware finding. Chalk also needs review because some flow semantics
are unsupported. See [first-run results](first-run.md) and [STATUS.md](../STATUS.md).

## Supported core surfaces

- Pre-install `guard` scans for npm packages, GitHub references, and local
  directories.
- Dependency audits for npm, pnpm, and Yarn manifests.
- Baseline-based `recheck` monitoring.
- The local stdio MCP server, connect-time MCP manifest audit, and stdio runtime
  proxy.
- A Node.js 18+ runtime with no dependencies. Historical CI covers the supported
  floor, LTS lines and current Node; that is not a fresh check of this candidate.
- npm releases with provenance, tests, benchmark gates, and a self-audit.

Use a maintained Node.js release for production and CI. Node 18 still sits within
the published compatibility floor, but it is end-of-life upstream. Dropping it
would be a deliberate compatibility change, not a silent patch update.
The 2026-11-29 deployment checkout passed 1,223 general tests (five existing
optional/platform skips), 33 website checks, 23 hosted MCP unit checks and
12 local protocol checks. Live MCP checks passed 15/15. See the deployment
record for source identity and separate npm release evidence.

## Experimental or opt-in

- Development [Python wheel, Actions, skill/plugin, Rust/Go and VSIX update scans](scan-surfaces.md)
  include optional Jev review and opt-in Cargo artifact verification. They retain
  mandatory behavioral holds and are not in the verified published 1.5.3 archive. The
  original VSIX UI remains separate; its core is reused by the new adapter.

- [Jev review](integrations/jev.md) is an opt-in hosted advisory for CLI guard
  and evidence scans; it does not affect verdicts or installation authorization.
- The Hookshot package-install gate is Experimental, because it depends on an
  external agent-hook ABI and on cautious command parsing.
- The browser extension is load-unpacked only and is not published to a store.
- `pkgxray canary` is opt-in and executes untrusted lifecycle scripts inside an
  OS sandbox. It confirms observed malice but never clears a package.
- Compose is experimental and bundled since 1.3. It scans selected
  local JavaScript sources without executing them and never approves installation.
- Local VM scans are experimental, explicitly enabled execution since 1.3. Trusted boot assets must be built separately. The VM runbook records
  actual macOS ARM64 guest checks; Linux/Windows guest checks remain outstanding.
  No VM execution is exposed by the public MCP endpoint or website.

## Current priorities

1. Retain mandatory scan and receipt checks across every approval consumer,
   and rerun release gates for each future npm archive.
2. Gather independent tester feedback on setup, review noise, coverage gaps and
   actionable evidence; the local convenience cohort is not user acceptance.
3. Improve large-package worker reliability and remaining computed-target and
   behavioral coverage within bounded analysis, without turning incomplete
   scans into approvals.
4. Keep npm, website and hosted MCP deployment evidence current; review and publish
   future Registry descriptors separately (Registry 1.5.0 verified 2026-11-29).

These priorities show direction. They are not promised release dates. Public
proposals and status changes belong in focused issues and pull requests. Work
that touches security follows [SECURITY.md](../SECURITY.md).
