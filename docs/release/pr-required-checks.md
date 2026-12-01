# Proposed required PR checks

The local workflows expose two distinct check names on every pull request, including documentation-only changes:

- `pkgxray PR core required` waits for provenance verification, all five Linux Node versions, both cross-platform jobs, all six packed-platform combinations and Linux sandbox tests.
- `pkgxray PR release required` waits for release validation and the digest-checked artifact transfer. Validation includes docs, website generation/validation, homepage interactions, scanner-engine parity, generated calibration parity and all regression gates. Publication and published-artifact verification are excluded because PRs must skip publication.

Each aggregate uses `always()` and accepts only the exact mandatory dependency set with every result equal to `success`. Missing, skipped, cancelled, failed or unexpected dependencies fail the check. Core prerequisite jobs have no job-level condition or allowed-failure setting. Release validation retains its existing action-tag exclusion, which always admits pull requests; any future skip still fails the aggregate. Matrix fail-fast remains disabled. Cancellation or a workflow that never starts does not produce a passing aggregate.

This is local wiring, not configured branch protection. After reviewed hosted runs, configure both exact names as required checks and verify the expected GitHub Actions source. Do not require path-filtered legacy contexts instead. No remote workflow, ruleset, environment, credential, tag or publication setting was changed. The release environment remains unbound until real protection settings are configured and read back. Existing matching protected-tag publication gates and validation-only manual dispatch policy remain unchanged; a protected-ref signal does not verify a signature or reviewer approval.

The aggregate checks job conclusions. They do not prove every test ran: intentional test-level skips and optional test modes retain their existing semantics. Workflow edits are security-sensitive and still require source review; an aggregate cannot authenticate changes to its own policy.

Focused tests extract the exact Node heredoc body from each workflow and execute it with the current Node binary on every platform, including native Windows. Separate POSIX bash integration checks cover success and skipped prerequisites; only those shell checks skip on Windows.
