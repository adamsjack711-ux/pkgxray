# Proposed required PR checks

The local workflows expose two distinct check names on every pull request, including documentation-only changes:

- `pkgxray PR core required` waits for provenance verification, all five Linux Node versions, both cross-platform jobs, all six packed-platform combinations and Linux sandbox tests.
- `pkgxray PR release required` is owned only by `release-pr.yml`, an unconditional PR-only entrypoint. It waits for the shared `release-validation.yml` call, including validation and digest-checked artifact transfer. Validation includes docs, website generation/validation, homepage interactions, scanner-engine parity, generated calibration parity and all regression gates. Publication and published-artifact verification are excluded because PRs must skip publication.

Each aggregate uses `always()` and accepts only the exact mandatory dependency set with every result equal to `success`. Missing, skipped, cancelled, failed or unexpected dependencies fail the check. Core prerequisite jobs have no job-level condition or allowed-failure setting. The shared validation and transfer jobs are unconditional. Only the separate release caller excludes action-only release tags; the PR caller always requests validation. The PR aggregate also requires the transfer-complete output and a false publication grant; missing outputs fail even if a called workflow were skipped. Matrix fail-fast remains disabled. Cancellation or a workflow that never starts does not produce a passing aggregate.

This is local wiring, not configured branch protection. After reviewed hosted runs, configure both exact names as required checks and verify the expected GitHub Actions source. Do not require path-filtered legacy contexts instead. No remote workflow, ruleset, environment, credential, tag or publication setting was changed. The release environment remains unbound until real protection settings are configured and read back. Existing matching protected-tag publication gates and validation-only manual dispatch policy remain unchanged; a protected-ref signal does not verify a signature or reviewer approval.

The aggregate checks job conclusions. They do not prove every test ran: intentional test-level skips and optional test modes retain their existing semantics. Workflow edits are security-sensitive and still require source review; an aggregate cannot authenticate changes to its own policy.

Focused tests extract the exact Node heredoc body from each workflow and execute it with the current Node binary on every platform, including native Windows. Separate POSIX bash integration checks cover success and skipped prerequisites; only those shell checks skip on Windows.

## Publishing can remain held while PR checks run

The legacy publishing workflow is `release.yml` (existing workflow ID 309543965). Disabling that file also disabled its former PR validation, so the required release check now lives in a different workflow file, `release-pr.yml`. The old publishing ID can remain disabled while the new PR entrypoint calls the uncredentialed shared pipeline. No PR trigger or duplicate required-context name remains in `release.yml`.

Both callers use `./.github/workflows/release-validation.yml`, which GitHub resolves at the caller's commit. The shared definition owns the full tests/docs/website/regression/one-pack/strict-retained/upload/transfer pipeline. It accepts only the dry-run boolean, has read-only contents permission, declares no secrets and receives no inherited credentials. Its caller event/workflow/ref check permits only the PR entrypoint or release/manual entrypoint; matching protected-tag and manual-validation-only policy still run before tests or packing.

The shared workflow exports the archive digest, publication grant, package version, source revision/build and completion marker only through the successful transfer job. Downloads use the fixed same-run artifact without a caller-selected run, ref, repository or artifact name. The PR aggregate requires the shared job's exact successful result and completion/nonpublication outputs. The release caller additionally requires a release event, protected tag and matching policy grant before its separate checkout-free publish job can use the same digest.

These are local definitions and focused tests, not hosted-run evidence. Required App15368 contexts, real settings, environment-only token routing, signed tag review and the actual final artifact still require the separately authorized readbacks/approvals. The environment-only publishing patch stays unapplied until those settings exist.

GitHub documents [same-commit local reuse and workflow outputs](https://docs.github.com/en/actions/how-tos/reuse-automations/reuse-workflows) and the [caller-associated context and non-elevatable token permissions](https://docs.github.com/en/actions/reference/workflows-and-actions/reusing-workflow-configurations). `github.workflow_ref` is the caller; the separate `job.workflow_ref` identifies the called file. Neither is a tag-signature or approval proof.
