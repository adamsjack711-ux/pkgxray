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
If either sandbox is missing, fails to start, times out, or provides incomplete
coverage, the result is `DENY`.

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

## First resolution rule

The initial 1.3 rule resolves the narrowest common case: a package whose only
review-grade finding is the existence of an npm install hook. It may become
`ALLOW` only when all of the following are true:

- source and vulnerability checks completed;
- the published artifact was compared with its declared repository, or its
  build provenance was cryptographically verified;
- the artifact has a SHA-256 identity;
- no mandatory static-analysis gap remains;
- every declared install lifecycle hook completed in a qualified sandbox;
- the public import phase completed;
- filesystem, network and resource confinement were active; and
- no behavioral finding or egress was observed.

This is a policy decision over combined static and behavioral evidence. The
sandbox result itself remains `not-observed`, never `safe`: quiet execution is
not proof that sandbox-aware malware is harmless.

All other unresolved categories currently terminate at `DENY`. They will move
to category-specific resolvers rather than being blanket-cleared by a quiet
sandbox.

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
