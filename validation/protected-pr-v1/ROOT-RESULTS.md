# Protected dependency-review checkpoint

The fixed local verifier and opt-in Action adapter are implemented and tested.
The workflow example remains inactive: no GitHub branch protection, runner group,
production key, required check, push, publication or deployment was configured.
This reviews dependency inputs, **not the safety of an entire PR or an install**.

Baseline: `33718fc43e8e96861c89784937d80e49714de46a`.
Core scanner/install BUILD_ID remains `b53f08ea8f978b8e0e15a70c86b9af18d62febc6102f41b96214aada45c01e73`.
The separate controller BUILD_ID is `1accbda6caca304172c07a8b8c9e2e60a8d67f0f33cd403a71826dae43dd862a`.
Final controller correction: `4aa2561`; final public-retained test source:
`a6a2ad59d8868392dd6662e30c55d6549524b162`. Exact per-run source IDs are in the raw reports.
Image: `sha256:b0b353a7a4febb827cc59fc163457bb73a2a679c9b8e7318b6c199ca08371620`, Linux/arm64, on a macOS Docker host.
Native Linux host execution is unmeasured; the later UID/GID portability branch
is explicitly not counted as another supported platform cell.

## What changed

The worker receives independently selected base/head40hex commit IDs and a public
repository identity from read-only operator selection. It extracts only root
`package.json` and `package-lock.json` blobs from a read-only bare repository,
validates commit/tree/blob hashes and regular blob modes, and never checks out
or runs PR code. Application source, root lifecycle commands and workflow files
are not security-scanned here. Unrelated PR changes can legitimately pass this
dependency-only review.

The fixed worker requires unprivileged UID/GID, zero capabilities,
no-new-privileges, read-only scanner/controller/operator/repository/evidence,
read-only image and an explicit virtual-mount allowlist with no network interface
outside loopback. Git receives a minimal environment, fixed trusted binary,
no filters/hooks/replacements/lazy fetching, bounded data and no shell commands.
Core scanner bytes are hashed independently before importing them. Controller
identity binds seven files, including Action dispatch and input schema, and
rejects source aliases/hardlinks. Operators still must trust the pinned image,
host, daemon, controller and authorized signer; these checks cannot attest a
compromised host.

The worker verifies existing signed observations against the exact selected Git
input bytes and protected current local policies/trust. Only a fully compared
SAFE result exits0; REVIEW, BLOCK, unknown and unavailable evidence fail. There
is no npm install/build, no registry acquisition, no model request and no install
authorization. Normal verification receives public operator data only. One
negative fixture intentionally mounts a disposable signing-key file and confirms
refusal; no production credential is used or retained.

The Action adapter invokes only the fixed root-owned launcher, matches receipt
repo/base/head to simulated trusted GitHub metadata, checks both identities and
the structured decision digest, and owns its SAFE-only threshold. No PR input
can choose the launcher or loosen policy. Its real Docker exercise is separate
from unit tests with mocked ownership. Metadata authenticity still depends on a
trusted default-branch workflow and isolated runner provisioning; these tests do
not simulate GitHub's server or establish hosted enforcement.

## Actual outcomes

| Population | Baseline | Final | Skips |
|---|---:|---:|---:|
|23 unique protected runner cases |0/23; all23 unsupported |69/69 across3 repeats |0 |
| Supported SAFE review jobs |Unsupported |12/12 |0 |
| Negative review jobs refused |Unsupported |57/57;0false SAFE |0 |
| Expected outer and nested reasons |Unsupported |69/69 |0 |
| Local Action adapter scenarios |Not measured as a baseline population |24/24 across3 repeats |0 |
| Action SAFE positives / negative refusals |Not measured |3/3 and21/21 |0 |
| General repository tests |Prior1321/1326,5existing skips |1352/1357,0failures |5existing |
| Focused reader/identity/Action checks |New coverage |34/34 |0 |

All69 runner jobs preserved the mounted input trees and existing node_modules
marker, emitted no lifecycle/hook marker, matched successful executable allowlists,
and made no INET socket/connect/send calls. Kernel-local AF_NETLINK interface
inspection appears in traces and is not an external network connection. All24
adapter outcomes also preserved inputs and retained `installationApproved:false`.
These counts describe review decisions, not unauthorized-install measurements.

The [full23-case matrix](README.md), raw public operator inputs, signed envelopes,
receipts and traces are retained. Separate post-run code checked69/69 retained
receipt/envelope/trace bindings. A second checker matched138/138 expected
historical signature outcomes:126valid signatures,3invalid signatures,
3malformed envelopes and6intentionally missing-trust checks. Missing trust is an
expected refusal, not a verified signature or a skipped case. These rechecks do
not renew freshness/revocation authorization or replay the original deleted Git
object stores; they do not prove unseen revocations are known.

The five existing general-test skips remain opt-in real registry proxy,
published README smoke, two real Sigstore/provenance checks and the Windows-only
refusal test on Darwin. Mandatory new acceptance has no skips.

## Measured fixes and iterations

The original22 cases were frozen in `b73ab92`. Initial21/22 reflected an incomplete
benign-fixture category policy; explicit monitoring of those harmless expected
facts restored22/22 without changing outcomes. The separate PR023 regression was
frozen before fixing a real extra-mount bypass: a harmless bind under `/dev`
incorrectly returned SAFE. It now refuses3/3 while all12 approved jobs succeed.
Independent source-identity probes also caught Compose/ancestor symlink acceptance
and omitted Action routing/schema files; six regressions now cover both fixes.
Two archived-copy control removals produce four false SAFE counterexamples and
are detected2/2: missing readonly enforcement and waived REVIEW enforcement.

Other iterations are retained and labelled: an unshared host temp path prevented
Docker startup, fixture local clones initially hardlinked Git objects, and a
completed repeat set did not yet exercise the PR005 failOn payload. Final runs
confirm that payload exists in the selected commit. Earlier captures lacked
public verification keys; final public-* captures actually reran all69 jobs with
public operator data retained. No replacement key was invented for old runs.
A first independent trace parser counted AF_INET text inside NETLINK response data;
its preserved failure was corrected to inspect actual socket/connect/send calls.

## Timing and reproduction

Observed p95 Docker review-job time: **1480.25ms**.
It includes Docker/Git/verification/strace, excludes trusted producer preparation,
and is not a paired baseline comparison or added install time. Final-source
added install p95 and portable install-bundle size are not measured by this
observation-only component.

```sh
# Explicit online image preparation; --network host was needed only because
# this development Docker VM's default bridge was unavailable.
docker build --network host -t pkgxray-protected-pr:local ci/protected-pr-v1
# One harmless SAFE local demo:
node benchmark/protected-pr-v1/run.js --case PR-001
# Full runner cases; repeat these two commands3times with fresh output paths:
node benchmark/protected-pr-v1/run.js --output validation/protected-pr-v1/replay-NEW
node benchmark/protected-pr-v1/run-v1.1.js --output validation/protected-pr-v1/replay-regression-NEW
# Eight real local adapter cases; simulated metadata, no hosted event:
node benchmark/protected-pr-v1/action-demo.js validation/protected-pr-v1/action/replay-NEW
# Recheck the retained final fixture artifacts:
python3 ci/protected-pr-v1/recheck.py validation/protected-pr-v1 --public --output validation/protected-pr-v1/recheck-NEW.json
node ci/protected-pr-v1/recheck-signatures.js validation/protected-pr-v1 --output validation/protected-pr-v1/signatures-NEW.json
npm test
npm run lint
```

Recheck outputs use exclusive creation; select fresh output names before rerunning. Docker verification always uses network none. The
pinned image is inspected/resolved to its ID before executing fixture jobs.

## Remaining work

Existing six readiness records remain bound to the unchanged core scanner/install
runtime; they are not relabelled as evidence for this new controller. Readiness
remains6/34. Next is trusted input/acquisition/signing automation and operator
provisioning, followed by an approved hosted trial and required-check configuration.
The [inactive workflow guide](../../docs/protected-pr-workflow.md) explains the
host trust assumptions and current GitHub event-policy compatibility concern.
No hosted rollout has been tested. Independent labelled accuracy, external users,
Socket comparison, broader dependency layouts, native platform cells and realistic
performance remain pending. The user has no external testers or Socket account.

Raw image-build console bytes are retained in `.raw.gz` sidecars; the readable
`.log` copies normalize console carriage returns. Signed inputs, receipts and
syscall traces were not reformatted.
