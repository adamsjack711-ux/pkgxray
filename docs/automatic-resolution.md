# Automatic resolution (1.3 development)

Version 1.3 changes `REVIEW` from an operational verdict into an internal
escalation state. The `resolve` pipeline always terminates with `ALLOW` or
`DENY`:

```text
static scan -> allow / deny / sandbox escalation -> deterministic allow / deny
```

Run the development surface with:

```sh
pkgxray resolve npm:package@version --yes-run-untrusted-code
```

`resolve` requires an exact npm version. Local directories and mutable npm tags
do not provide the retained registry archive identity required by this evidence
contract and are rejected before scanning.

The explicit execution acknowledgement is required by the local backend because
it executes hostile package code. For unattended automation, configure the
separately deployed hosted resolver:

```sh
export PKGXRAY_RESOLVER_URL=https://resolver.example/v1/resolve
export PKGXRAY_RESOLVER_TOKEN='<at least 32 random bytes>'
pkgxray resolve npm:package@version
```

The token is accepted only through the environment, never a command-line flag,
and is not passed to package code. Configuring the authenticated remote backend
is the execution authorization; `--yes-run-untrusted-code` remains unnecessary
there. The resolver never silently falls back from remote to local execution.
If the selected sandbox is missing, fails to start, times out, or provides incomplete
coverage, the result is `DENY`.

## Local container execution

The container scenario can run entirely on your own Docker engine. It needs no
Cloudflare account, remote resolver, subscription, or Cloudflare SDK. A local
Linux-container engine must already be running; on macOS this can be Colima.
From the repository root:

```sh
npm --prefix services/resolver-worker run build:local
npm --prefix services/resolver-worker run test:local
node bin/audit.js resolve npm:package@1.2.3 --local-container --yes-run-untrusted-code
```

The image build downloads its pinned Node base and Debian system packages.
Subsequent execution uses the already-built `pkgxray-sandbox:local` image without
pulling images. Rebuild and rerun the local tests after runner or image changes.
The equivalent Docker build is:

```sh
docker build -f services/resolver-worker/Dockerfile.local -t pkgxray-sandbox:local services/resolver-worker
```

`--local-container` overrides `PKGXRAY_RESOLVER_URL` and never uploads the
artifact to a hosted resolver. It cannot be combined with `--resolver-url`,
`--tls-mitm`, or `--keep-sandbox`. Local execution still requires
`--yes-run-untrusted-code` or `PKGXRAY_ALLOW_EXECUTION=1`. Without this flag,
the existing local OS backend remains the default when no remote URL is set.
There is no automatic fallback between backends.

The local backend copies and verifies the exact artifact in a private temporary
directory, pins the image by its immutable local ID, and starts a fresh
container with:

- no network, published ports, host directories, or Docker socket; only the
  copied archive is bind-mounted, read-only;
- a read-only root filesystem and bounded temporary filesystems;
- Docker's seccomp protection, no new privileges, and restricted capabilities;
- a 256 MiB memory limit, one CPU, and 128 total processes, plus the runner's
  tighter per-user process/file limits and phase deadlines;
- package code running as an unprivileged user, separate from the root-owned
  monitor and evidence files; and
- a hard container scenario deadline and removal on completion, failure, or
  client timeout. Failed cleanup denies resolution and reports the container
  name for manual removal.

The client refuses TCP/SSH Docker contexts and engines without Linux seccomp,
memory limits, or process limits. It inspects the container's applied settings
before starting package code. Copied archives are removed after the run. An
uncatchable host crash can interrupt cleanup; the in-container deadline still
bounds execution while the engine is running, but stopped containers may need
manual removal.

This trusts your Docker daemon and locally built image. On Linux, containers
share the host kernel; on macOS the Linux container runs in the engine's VM.
Neither arrangement proves protection against a kernel or engine vulnerability.
Use a dedicated disposable VM for high-risk samples and keep the engine patched.
Quiet execution still cannot clear an unresolved static review. Local evidence
must match the artifact, scanner, policy, scenario and image, and syscall
monitoring must be complete before explicit risk acceptance can apply.

Execution is local, but normal package acquisition, OSV checks and repository
checks can still contact their respective services. Supplying `--archive` with
its `--integrity` avoids downloading the package; disabling online checks leaves
documented coverage gaps and does not authorize an incomplete review.

## Hosted execution boundary

The reference service lives in [`services/resolver-worker`](../services/resolver-worker/README.md)
and uses the Cloudflare Sandbox 1.0 Durable Object container API. Its request
contract deliberately exposes one fixed scenario rather than arbitrary command
execution:

- the client uploads the exact retained registry `.tgz`, after re-hashing it;
- an HMAC binds the request ID, timestamp, byte length, artifact SHA-256,
  scanner build, policy digest and scenario version;
- stale requests, redirects, unsupported scenarios, oversized archives and
  oversized responses are rejected;
- resolver DNS is validated as public by the same lookup used to open the TLS
  socket, preventing a preflight-check/DNS-rebinding gap;
- authenticated request IDs are single-use during the accepted clock window,
  so a captured request cannot be replayed into duplicate executions;
- a unique container is created for each request with public Internet disabled;
- the upload length and SHA-256 are verified again inside that container;
- archive entries are listed before extraction and rejected for traversal,
  links, special files, excessive entry counts or excessive uncompressed size;
- install hooks and the public import surface run with hard time and output
  bounds, decoy credentials, and syscall monitoring as a dedicated unprivileged
  user, while the monitor and evidence files remain root-owned;
- the response is signed and must carry the same evidence binding plus a sandbox
  image identity before it can influence policy; and
- the container is destroyed in `finally`, including failed and denied runs.

The package never receives the resolver secret, npm credentials, registry
credentials, or arbitrary host environment variables. A blocked network attempt,
decoy credential read, write outside the workspace, missing syscall monitor, or
incomplete phase prevents an automatic allow.

## Quiet execution remains denied

Automatic clearance of install-hook reviews is disabled. Every unresolved
static review terminates at `DENY` after detonation unless the owner explicitly
accepts the exact artifact risk as described below. A quiet run cannot establish
equivalence with npm lifecycle execution or exclude dormant behavior. The
runner uses a reduced environment and does not install dependencies; its result
remains supporting evidence, never a proof of safety. This restriction applies
to both local and hosted backends.

## Accepted risk

The package owner still controls authorization. A `.pkgxray.json` `allow` entry
can authorize an exact artifact after the sandbox run:

```json
{
  "allow": [{
    "pkg": "legacy-package@2.4.1",
    "sha256": "<exact artifact sha256>",
    "reason": "Required by the legacy build in an isolated runner",
    "expires": "2026-12-31"
  }]
}
```

For automatic resolution, a written `reason` is mandatory. The result remains
explicit about both facts:

```text
assessmentDecision: deny
decision: allow
automaticResolution.code: risk-accepted-after-sandbox
```

The override does not skip detonation and does not rename the assessment to
safe. It can authorize review-grade uncertainty, but cannot override a hard
static block, sandbox-confirmed malicious behavior, an incomplete CVE check, an
incomplete repository/provenance check, or incomplete sandbox coverage. If the
sandbox cannot start, the pipeline still denies because no automatic test
occurred. Published vulnerabilities and other immutable policy categories
retain their existing non-overridable behavior.

## Result contract

The new command adds:

- `staticDecision`: the original `allow`, `review`, or `deny` state;
- `resolutionState`: `resolved`;
- `automaticResolution.code`: a stable machine-readable reason;
- `automaticResolution.sandbox.coverage`: isolation, lifecycle and import
  completion; and
- `automaticResolution.evidenceCoverage`: source, CVE, repository/provenance
  and artifact-identity completion;
- `decision`: the terminal `allow` or `deny` decision.

Sandbox evidence is bound to `artifactSha256`. Cached or remote evidence must
also be bound to the scanner build, policy digest, sandbox image and scenario
set before it can authorize installation.

## MCP workflow continuity

MCP enforcement is session-scoped. Repeated calls to an unchanged, approved
tool use the in-memory session decision and do not ask for repeated approval.
When one call is denied, the proxy keeps the server session alive and returns a
structured result with `scope: call`, `session: active`, and
`continuationAllowed: true`. This lets an agent continue with approved tools or
another workflow path without weakening the denied capability.

Manifest drift pauses calls only while the same live session is automatically
re-enumerated. A new or changed capability is not inherited by the prior grant.
High-confidence malicious evidence remains denied even under an accepted-risk
workflow; continuity is not a blanket bypass.
