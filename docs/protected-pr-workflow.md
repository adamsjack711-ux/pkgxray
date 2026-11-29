# Protected PR review adapter (local pilot)

The opt-in `protected-pr: 'true'` Action mode invokes one operator-installed
launcher, `/usr/local/libexec/pkgxray-protected-pr`, with no arguments. It accepts
only a complete SAFE comparison tied to the repository and exact base/head commit
IDs from the trusted workflow's `pull_request_target` event context. REVIEW,
BLOCK, incomplete evidence, invalid receipts and missing infrastructure fail the
job regardless of `fail-on`. This is dependency review, **not installation
approval**. `advisoryOnly:true` and `installationApproved:false` remain mandatory.
The existing package, manifest and raw `changes-*` modes keep their behavior; they
cannot be combined with protected mode.

[examples/protected-pr-workflow.yml](../examples/protected-pr-workflow.yml) is an
inactive template. Its all-zero Action SHA intentionally fails to resolve. No
GitHub workflow, runner group, branch protection, required status check or hosted
rollout is configured by this file or the local demo. Review and provision those
separately; the demo proves only the stated local managed-runner boundary.

## Provision the trusted boundary first

Use an isolated, disposable Linux host reserved for the trusted default-ref
workflow. Restrict its runner **group** to that workflow and repository; matching
labels alone does not restrict access. Never reuse a host after a job that can run
untrusted PR code. Protect the default workflow and pinned Action revision from PR
modification. GitHub warns against executing untrusted code with
[`pull_request_target`](https://docs.github.com/en/actions/reference/security/securely-using-pull_request_target)
and documents the persistent-compromise risks of
[self-hosted runners](https://docs.github.com/en/actions/reference/security/secure-use).
The template performs no PR checkout, `run:` command or package install.

Install the fixed launcher as a root-owned, regular, executable, unshared file.
Every ancestor directory must be root-owned, nonsymlinked and not group/world
writable. Provision the reviewed scanner and controller versions independently;
the receipt must match this pinned Action's scanner BUILD_ID and the hash of its
fixed controller/adapter sources. A different host launcher path, command, image
or policy cannot be selected through Action inputs or environment overrides.
A compromised root administrator, trusted workflow, Docker daemon, Node launcher
or authorized signer remains outside this local boundary. A preload can execute
before application checks, so the Action host itself must be trusted and clean.

The operator must provision an immutable bare repository, a strict selection of
repository/base/head commits, current trust and policies, and the separately
created signed before/after envelopes. The verifier's fixed container mounts are
read-only `/operator`, `/repository`, `/scanner`, and `/inputs`, with writable
`/output`. The controller enforces a network-disabled verification container,
nonroot UID, zero capabilities and no-new-privileges. No Docker daemon socket,
host credentials or signing key belongs in that container. The repository is
read through trusted Git blob operations; no checkout, PR hook, lifecycle script
or PR package code is executed. This mode has no fallback to npm or raw snapshots.

Artifact acquisition and observation signing are separate, explicitly authorized
trusted preparation steps, using the existing local snapshot CLI. Never give a
PR job the private key or generate signatures from a caller-authored outcome.
Current local trust cannot reveal a revocation it has not received. Core local
preparation and verification need no account, hosted service, subscription or
registry proxy; this optional GitHub adapter naturally uses a GitHub workflow.

The [trusted local preparation pilot](trusted-preparation.md) automates signing
from staged archives and exact selected Git blobs, then exports only the public
verification kit. Its keyed producer and this keyless verifier run separately;
it does not acquire archives or activate this workflow.

## Event and receipt binding

The adapter requires Linux, `GITHUB_EVENT_NAME=pull_request_target`, a bounded
regular event file, matching event/base repository names and `GITHUB_REPOSITORY`,
and exact lowercase 40-hex base/head IDs. These are trusted workflow-owned server
context inputs, **not a cryptographic GitHub event proof**. It compares them with
the independently provisioned controller selection. A stale operator selection
for another head cannot clear the current event. The operator must coordinate
provisioning with each new selected pair; absent or mismatched inputs fail closed.

The launcher child receives only fixed PATH, HOME and LANG values, no event,
workspace, Action inputs, GIT/NODE overrides, token or inherited secrets. The
adapter does not pass selected commits as launcher arguments; they come from the
operator configuration. It captures bounded stdout as JSON, ignores stderr, and
never relays received text through GitHub workflow-command parsing.

Every accepted receipt has an exact schema, expected exit/verdict mapping,
`advisoryOnly:true`, `installationApproved:false`, matching repository/commit
selection, current scanner/controller IDs, snapshot IDs, project blob digests,
envelope-file digests and a rehashable decision identity. Only `PR_REVIEW_SAFE`,
`status:compared`, `verdict:safe` with the complete expected review reason passes.
Malformed or early boundary failures without verifiable fields produce a generic
`PR_ACTION_INVALID` denial. Reports are created privately with mode 0600; only the
fixed verdict and report path are Action outputs. Summaries contain allowlisted
verdict/reason values rather than source, submitted errors or envelope contents.
No raw source or secret is required in the adapter's audit report; dependency
observations and their privacy limits are described in
[authenticated-changes.md](authenticated-changes.md).

Unit tests explicitly mock launcher ownership, platform and execution. They prove
adapter parsing and fail-closed control flow, not real root ownership, Docker
confinement, GitHub event authenticity or deployment. Real disposable Linux
runner traces and the frozen local runner matrix are separate evidence. No Socket
parity or universal PR/install enforcement is claimed.

GitHub's current [pull_request_target guidance](https://docs.github.com/en/actions/reference/security/securely-using-pull_request_target) explains why privileged review must never execute PR code. The [Actions policies documentation](https://docs.github.com/en/actions/concepts/about-actions-policies) also announces a default public-repository restriction on that event from December 2, 2026. This inactive example does not establish that the repository's current execution policy permits it; policy compatibility and hosted execution must be assessed before any activation.
