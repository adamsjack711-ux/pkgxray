# pkgxray status

## 1.5.4 security maintenance candidate, 2026-12-14

- Checkout: `~/pkgxray/security-154-mcp-triage-opt-in`, branch `security/1.5.4-mcp-triage-opt-in`, based on the 1.x bookkeeping integration at `404f180cd`. The default-deny MCP policy-write fix was committed locally as `16be8304e`; protocol negotiation and release preparation followed. Remote main `5399ca35f` was then merged locally; website validation passed again and packed archive bytes remained identical. At the 2026-12-14 checkpoint, npm still published 1.5.3 and no push, tag, workflow dispatch, publication, Registry update, or deployment had occurred. See the 2026-12-15 update below for subsequent remote work.
- The candidate package and MCP descriptor are version 1.5.4. `publishedCliVersion` remains 1.5.3 so public install examples stay truthful until npm verification; lint and documentation tests use that published identity. Remove or advance that staging field only with the post-publication documentation update.
- Candidate archive: `/private/tmp/pkgxray-maintenance-154-release/pkgxray-1.5.4.tgz`, SHA-256 `1413cc3253035a05f606761dea4df24360f5bf90ef0f3df595638ce3d62f1f0c`. The packed runtime smoke checked both MCP launchers and default-denied triage. The isolated inert published-versus-candidate reproduction refused the policy write and preserved BLOCK. Private raw reproduction is held in `~/pkgxray-security-evidence/2026-12-14-mcp-triage/`.
- Full suite: 1,287 passed, five skipped, zero failed. Lint, docs smoke, website validation, the 84-case calibration benchmark, and the archive release self-guard passed; the benchmark reported zero false blocks and zero full misses within its corpus. At that checkpoint, the protected GitHub release workflow dry run and its artifact transfer had not run. The candidate was prepared locally, not published or accepted.
- On 2026-12-15, the release workflow's 180-case synthetic adversarial baseline and 20-case synthetic holdout both passed with zero SAFE misses and zero false blocks within those fixtures. No local GPG or SSH signing key was configured for the release policy's signed tag step. That identity gate needs maintainer setup or an approved signing route before a tagged GitHub Release.
- The release workflow now checks a reviewed SHA-256 before artifact upload or publication: `expected_sha256` on manual dispatch, or one `Archive-SHA256:` line in a GitHub Release body. The local release-event and dispatch simulations accepted the retained 1.5.4 archive and rejected a wrong hash. Focused release tests (6/6), lint, docs smoke and workflow YAML parsing passed; repacking kept SHA-256 `1413cc3253035a05f606761dea4df24360f5bf90ef0f3df595638ce3d62f1f0c`. The protected GitHub workflow had not run at that checkpoint.
- On 2026-12-15, Jack approved the patch sequence. The branch was pushed and draft PR #148 opened. The release workflow dispatch returned HTTP 422 because the workflow is `disabled_manually`; no dry run or publish job started. The first push audit found `ws@8.21.0` in the hosted Worker's development lockfile. This branch now pins patched `ws@8.23.0`; `pkgxray audit services/public-mcp/package-lock.json` reports 133 SAFE, zero REVIEW/BLOCK. Worker unit tests (27), local Wrangler HTTP smoke, Wrangler packaging dry run, and root lint passed after the update. The PR and protected workflow must be rechecked on the new commit before publication.
- Later on 2026-12-15, the protected release workflow was temporarily enabled for an approved dry run and returned to `disabled_manually` immediately after dispatch. Run `49607098172` failed before artifact upload because the Linux-packed archive did not match the reviewed macOS SHA-256 `1413cc3253035a05f606761dea4df24360f5bf90ef0f3df595638ce3d62f1f0c`; nothing published. PR #148's Node 18/20 jobs then exposed npm parsing an absolute local archive path with spaces or `#`. A relative path fix passed the focused install tests (20 passed, one skipped), the full local suite (1,288 passed, five skipped), lint, 84-case benchmark, packed runtime smoke and the inert MCP policy-write reproduction. The new macOS candidate at `/private/tmp/pkgxray-154-relative-pack/pkgxray-1.5.4.tgz` has SHA-256 `fd7dc52e25c1a8c38261fecb2892c827699dbf1e57799e43bf96bf5604beb79b`. Cross-version CI and Linux artifact inspection are pending; this is not an approved publish digest.
- Diagnostic protected dry run `49608553461` on `b2ee29eb3` passed validation and archive transfer; publish and post-publish jobs were skipped, and the workflow was returned to `disabled_manually`. Its Linux archive SHA-256 is `88a3f3a20faba988fcf5bec70abd11505d202a8189a987b95a1adbc6c5b67d29`. Extracted bytes differ from the macOS pack only by three extra README files (`components/compose`, `docs`, `services/local-vm`) in the Linux pack, due to differing npm pack behavior; this is a diagnostic archive, not an approved publication digest. The PR Node 18/20 rerun showed that older npm also misparses a relative archive path climbing out of stage under a project path with `#` or `?`. The next candidate copies each verified archive into the isolated staging project under a simple filename, then verifies the copy; focused local install tests (20 passed, one skipped) and lint passed. Cross-version CI and a new exact archive dry run remain pending.
- The staged-archive candidate then passed the full local suite (1,288 passed, five skipped) with loopback permission, docs smoke (10 passed, one skipped), lint, packed-runtime smoke for both MCP launchers, the inert policy-write reproduction (BLOCK preserved), and release self-guard with a completed clean OSV check. The local pack was produced before a final import compatibility cleanup, so its SHA-256 `babf9891a60fbbbbe44a2384c063d72673fa314b51c5f9ff04bfe744916d8d92` is diagnostic only. CI on the pushed revision remains the cross-version gate.
- Protected diagnostic dry run `49610454849` on `03b2856fc` passed validation and transfer, with publication skipped; its Linux archive SHA-256 is `b2461df690629eae54b04b79440a0952214455553e3c50dae42b892b322f41d7`. PR Node 18/20 tests still failed because npm resolved even `file:./archive.tgz` against `/tmp` when its working directory was under a project path containing `#` or `?`. The next repair runs npm in a private canonical `/tmp/pkgxray-install-*` workspace, then copies and re-verifies `node_modules` in a project-local workspace before atomic promotion. The focused installer suite passes on local Node 26/npm 12 and isolated Node 18/npm 10 (20 passed, one skipped each). The full local suite passed 1,288 with five skips; lint, docs smoke, packed MCP runtime smoke, the inert policy-write reproduction, and archive self-guard passed. The macOS pack SHA-256 is `c86cc3725b9aebadb53b817b3a0f0ce862db483d1e346363bcdf79f165e98732`. Full CI and a new Linux archive dry run are pending; no digest is approved for publication.
- Before publication: complete review of the updated PR and archive, run the protected workflow dry run on the reviewed revision, and satisfy the signed-tag release policy. Jack approved the patch sequence on 2026-12-15. A rollback to npm 1.5.3 would re-expose the policy-write behavior; a bad patch needs a forward fix or temporary local MCP disablement while the corrected archive is prepared.

## MCP maintenance candidate, 2026-12-14

- Branch `security/1.5.4-mcp-triage-opt-in` is based on `404f180cd` (`origin/chore/1.5.3-bookkeeping`, which already merged the current `origin/main` at `5399ca35f`). This branch prepares a supported 1.x maintenance fix; it is not published or deployed. The package and Registry descriptor still identify the last published `1.5.3` while the candidate is reviewed.
- The exact npm `pkgxray@1.5.3` tarball was fetched from the local npm cache and its SHA-1 matched registry metadata (`e8ab8b8b731e68f9070245e7cbe7e0c6f9b0ba26`). An isolated, offline MCP fixture confirmed the shipped local server advertises policy-writing triage by default and can replace a stored BLOCK with ALLOW. The detailed reproduction is retained outside the public checkout.
- The maintenance candidate hides and denies that MCP tool unless the operator starts the server with `PKGXRAY_MCP_TRIAGE_WRITE=1`. The same fixture now receives JSON-RPC `-32602` and preserves the existing BLOCK; the explicit opt-in path still works. Both entrypoints in a fresh packed archive pass the packed-runtime smoke, including direct-call denial.
- Focused MCP tests passed 20/20, the MCP security file passed 23/23, the cancellation reproduction passed, lint passed, docs smoke passed 10 with one skip, and the full local suite passed 1,286 with five skips and zero failures under the required macOS sandbox/loopback permissions. The release version bump, review, publication, registry/hosted coordination and live smoke are pending. No push or publication occurred.
- The default-deny fix was committed locally as `16be8304e`; it was not pushed. A later uncommitted protocol correction negotiates only known legacy MCP revisions, counter-offering `2025-11-25` to unsupported `initialize` versions. MCP TypeScript SDK 2.4.0 connected in auto mode at `2025-11-25` and rejected a modern-only `2026-07-28` pin. The full suite passed 1,287 with five skips, lint passed, docs smoke passed 10 with one skip, and a fresh packed artifact (SHA-256 `71d5786eb2dc6802b83398a7f61b27909a9c02c1baad4200977e359d7b39d4d8`) passed both MCP entrypoints and default-denied triage. The package version remains `1.5.3` until the maintenance release is prepared.

npm, hosted MCP and the MCP Registry **1.5.3 are published and verified** ([publication evidence](validation/release-1.5.3-2026-11-30/publication.json)). Source is pushed to `release/1.5.3`; no new Git tag or GitHub Release was created. The missing 1.4.0 tag/release has also been backfilled. The immediate priority is a clear first run and
feedback from 5–10 human users before another feature announcement.

## Current work

- Replace the obsolete Express SAFE demo with real 1.5.1 SAFE/BLOCK receipts.
- Explain Express’s computed view-engine load and Chalk’s flow-analysis gaps.
  Coverage holds remain enforced; there is no package-name allowlist.
- Published 100-package snapshot: 11 SAFE, 87 REVIEW, 2 BLOCK, zero errors;
  the historical ranking and missing artifact identities are disclosed. See [first-run results](docs/first-run.md).
- 1.4.0 release points to `132be5c`, whose 82 packaged files match npm byte for byte.
- Lead with agent install safety and no-key MCP setup. Keep optional hosted Jev
  in the integration docs with upload boundaries and affiliation disclosure.

## Shipped in this pass

- [PR #119](https://github.com/adamsjack711-ux/pkgxray/pull/119) merged the first-run,
  documentation and Action changes. The corrected website is deployed.
- The real GitHub Action is available as `adamsjack711-ux/pkgxray@v1`; CI smoke
  passed on Linux, macOS and Windows. The [Marketplace listing](https://github.com/marketplace/actions/pkgxray-package-security) is published.
- Discussions is enabled, five contributor issues are open, the profile README
  is updated, and the existing profile pin was verified.
- The [awesome-security PR](https://github.com/sbilly/awesome-security/pull/872)
  and [remote MCP PR](https://github.com/punkpeye/awesome-remote-mcp-servers/pull/6463)
  are open. Other directory requirements are in [submission status](docs/promotion/submission-status.md).

## Open launch gates

- Observe 5–10 real users connecting MCP and handling SAFE, REVIEW and BLOCK.
  Record setup friction, misunderstood findings, and whether they return.
  [Feedback form](.github/ISSUE_TEMPLATE/usability.yml).
- Resolve or clearly explain common-package holds before broad promotion.
- Record actual directory submissions and approval URLs; no listing is assumed.
- Measure active MCP installations per week with an explicit privacy design.
  Current request logs cannot establish unique clients. npm’s public download
  totals cannot reliably exclude our CI; do not present them as organic usage.

[Launch work](docs/adoption.md) · [Historical 1.3 evidence](docs/history/release-readiness-1.3.md).

Website and hosted MCP deployed 2026-11-29: [exact revisions, live verification and reproduction](validation/deployment-2026-11-29/README.md). Hosted scanner and suggested CLI are 1.5.0; the Registry listing was subsequently published and verified at 1.5.0 ([receipt](validation/registry-1.5.0-2026-11-29/README.md)).

The [1.5.1 release workflow](https://github.com/adamsjack711-ux/pkgxray/actions/runs/46283560874) passed archive validation, transfer verification, npm publication and downloaded-byte verification. Fresh published scans returned ms SAFE and Express/Chalk REVIEW; the Express summary now names its computed module load. The inert credential fixture returned BLOCK.

Current website deployment: `a67cdce5.pkgxray.pages.dev`, with 1.5.1 install commands and new versioned scan receipts. [Publication receipt](validation/first-run-2026-11-29/publication.json) records registry integrity, 141 archive files matching the release tag, source parity and the verified production page.

1.5.2 ships the modular detection engine. npm signatures and Sigstore provenance verified; all 165 archive files match signed tag v1.5.2. Hosted MCP health, initialization and the suggested CLI report 1.5.2. [Publication verification](validation/release-1.5.2-2026-11-29/publication.json).
