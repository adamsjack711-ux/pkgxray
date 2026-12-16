# Actions and Cargo candidate operation

This is a prospective runbook for the experimental adapters in this checkout,
not a publication or platform-test receipt. Follow the repository
[release policy](../release.md) for the complete package. The current maturity
pointer is [current-maturity.json](../../validation/current-maturity.json).
These adapters are not present in the verified published 1.5.3 archive. The 1.6.0 checkout is an
unpublished candidate; published install commands remain pinned to 1.5.3.

## Operator configuration

Run the trusted scanner separately from the inspected project. Do not run its
build, install hooks, workflows, action entrypoints or Cargo commands to perform
a source scan. Select a bounded source snapshot and retain the original inputs
and their provenance in a private location. CLI JSON contains source text; do
not publish it as an aggregate receipt.

For a local check without network requests, omit live Jev and artifact options:

```sh
node bin/audit.js scan actions /absolute/snapshot --format json
node bin/audit.js scan rust-go /absolute/snapshot --no-vulnerability-check --format json
```

`--jev-review-dry-run` adds a keyless preview without uploading selected source.
`--jev-review` explicitly uploads sampled source and filenames. Neither changes
the complete static report or installation authorization. Source evaluation
cases remain private and must not be sent to live Jev. Omitting
`--no-vulnerability-check` on Rust/Go permits OSV dependency-identity queries;
`--verify-artifacts` separately opts into bounded public archive acquisition.
Disabling these checks leaves visible missing coverage.

Local Actions scans do not acquire archive or revision verification merely by
hashing their own files. The trusted SDK's
[pinned root-Action path](actions-pinned-artifact.md) requires separately supplied
archive SHA-256 and raw Git proof. Local selected-source proof inputs are
SDK-only; CLI/MCP callers cannot supply proofs, transports or executable paths.
Cargo archive verification binds exact Cargo.lock checksums and supported
package identity, not publisher trust or historical incident identity.

For local MCP, explicitly set `PKGXRAY_SURFACE_SCANS=1` and a narrow
`PKGXRAY_MCP_ALLOWED_ROOTS` before launching the trusted `bin/mcp-server.js`.
Keep `PKGXRAY_JEV_REVIEW` unset or `0` to reject live uploads. The experimental
tool is `audit_local_supply_chain_surface`. Configure `vulnerabilityCheck:false`
and leave `verifyArtifacts:false` for a local-only Rust/Go call. Roots and live
upload enablement are operator configuration, never grants from inspected text.

Successful ordinary scans retain mandatory REVIEW coverage holds and false
installation authority; BLOCK findings remain BLOCK. CLI exit 2 means BLOCK,
3 means REVIEW or incomplete scan, and 1 means invalid arguments. Preserve
structured errors and coverage omissions when consuming results. Jev failure,
low probability, or an absent flow finding cannot approve an installation.

## Candidate and platform evidence

Record a clean source revision, runtime build ID, package version, exact packed
archive SHA-256 and the actual checks performed. Use
[the packed scanner runner](scanner-package-smoke.md) to exercise extracted
CLI/MCP/SDK entrypoints and original-only Jev parity. A source-tree test or pack
listing alone does not establish that the shipped runtime works.

| Check | Required evidence before a platform claim |
| --- | --- |
| Ordinary CLI/MCP | Actual test results on each claimed OS and Node version, with skips and unsupported paths retained. |
| POSIX Cargo/Action archive SDK | Actual packed runs on Linux and macOS, including trusted tar/permission boundaries and checksum/proof failures. Windows is outside this archive SDK scope. |
| Node compatibility | Preserve the declared Node >=18 floor; run the configured 18/20/22/24/26 suite and the packed 18/22/26 matrix. A configured CI job is not a passed run. |
| Jev | Preview without a key, operator-disabled live rejection, mocked success/failure, identical full static report and freshly calculated authorization. Real private-source uploads are not a readiness requirement. |
| Evaluation | Frozen candidate and independently sealed labels, original input integrity, all selected/error/not-run denominators and source abstentions. Synthetic gates remain engineering evidence. |

## Update, rollback and release handoff

Before updating, retain the previous exact scanner archive and its digest,
operator configuration, source snapshot identity and result schema. Compare
complete reports and authorization on inert compatibility fixtures using both
versions. Findings may legitimately change; explain changed holds, findings and
coverage rather than treating a lower finding count as improvement. Keep proof
and archive failures fatal through the actual SDK route.

Revert to the retained verified scanner artifact and configuration if the new
candidate breaks its declared interface or operating boundary. Re-run the same
inert fixtures and confirm version/build identity and installation holds.
Do not rebuild a historical version from an unpinned dependency environment or
silently replace its recorded evaluation results. Record the observed rollback
check separately from this plan.

The maintainer helper `scripts/packed-scanner-transition.js` exports
`runScannerTransition({ previousRoot, candidateRoot, previousBuildId,
candidateBuildId, temp, command })`. Both canonical roots must be trusted scanner
packages extracted from separately hash-verified archives, and `temp` must be a
new private directory. This API is not exposed to inspected projects, CLI scan
arguments or MCP. The caller supplies a trusted `command(driver)` that launches
the fixed Node driver under the packed runner's deny-all network/subprocess
preload, minimal environment, bounded output and deadline, then reconciles denied
attempts and cleans up. The helper does not supply an OS sandbox or perform
archive/provenance verification itself.

Its five fixed inert SDK cases cover a root action, direct workflow injection
and the three Rust sink roles. It runs previous, candidate and restored previous
runtimes, requiring distinct update builds, original byte preservation, original
Jev preview only, complete report/static policy parity within each stage, and
identical full reports/authorization after restoration. Candidate findings may
change. This is scoped compatibility evidence, not accuracy, a production
deployment or a substitute for the packed/platform matrix.

The release handoff must list completed and pending platform checks, independent
evaluation limitations, full-diff review, archive/provenance verification,
operator configuration and an observed update/rollback check. Publish the
reviewed artifact through the protected release workflow, then verify the
downloaded published bytes and actual entrypoints. Record npm, MCP Registry,
website and hosted-service changes separately under the release policy.
Until those actions and operational checks are evidenced, release maturity
remains 0/2. This runbook alone changes no score.
