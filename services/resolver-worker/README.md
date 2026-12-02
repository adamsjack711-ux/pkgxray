# pkgxray resolver worker

This private Worker is the disposable execution backend for pkgxray 1.3. It is
not part of the public `pkgxray` npm dependency graph.

Each authenticated request uploads the exact registry artifact that the local
scanner hashed. The request binds that SHA-256 to the scanner build, policy and
fixed scenario version. The Worker creates a unique Durable Object and Linux
container, starts it with public Internet access disabled, verifies the digest
inside the container, runs only the built-in npm install/import scenario, signs
the result, and destroys the container in `finally`.

The package under test never receives `RESOLVER_AUTH_TOKEN`, npm credentials,
registry credentials, or arbitrary commands from the caller. A syscall monitor
records decoy-credential access, external connection attempts, and writes
outside the workspace. Missing monitoring or incomplete execution denies
automatic resolution.

The client binds public-DNS validation to the resolver's actual TLS socket
lookup. Inside the container, the runner rejects traversal, links, special
files, excessive entry counts, and excessive uncompressed size before archive
extraction. Package hooks and imports execute as the unprivileged `pkgxray`
user; root retains ownership of the syscall trace and orchestration files so
package code cannot rewrite its own evidence.

## Local verification

For the local-only CLI backend, no service dependencies or Cloudflare account
are required. With a running local Docker engine:

```sh
npm run build:local
npm run test:local
```

This uses `Dockerfile.local`, which omits the Cloudflare shim, and exercises the
production `--local-container` client, its isolation settings, and cleanup. See
[the local CLI guide](../../docs/automatic-resolution.md#local-container-execution).

For the optional hosted Worker:

```sh
npm install
npm run check
npm run test:container
```

`npm run check` runs protocol and archive-policy tests, regenerates Worker
types, builds the production container, and performs a Wrangler deployment
dry-run. `npm run test:container` exercises benign execution plus credential
reads, network attempts, out-of-workspace writes, and unsafe archive entries
against the locally built image.

Container development additionally requires a working Docker-compatible
engine with the `buildx` plugin required by Wrangler. Set a local secret in
`.dev.vars` (which must never be committed):

```text
RESOLVER_AUTH_TOKEN=<at least 32 random bytes>
```

## Deployment

Public workers.dev and preview URLs are disabled. Configure a custom domain or
route for this Worker before deployment and set the client resolver URL to it.
The rate-limit binding admits about ten authenticated executions per minute
per Cloudflare location; it is not a global spending quota. Reserve namespace
731901 for this service or choose an unused namespace in your account.
Set account alerts and an appropriate edge policy before exposing the route.

Use a separate deployment and secret per trust group. Rotate the authentication
secret through `wrangler secret put RESOLVER_AUTH_TOKEN`, then update clients;
the old key stops working immediately. Package execution never receives this key.

Runner limits include 64 processes, 128 file descriptors, 8 MiB per file,
disabled core dumps, and 12 CPU seconds per process, in addition to the phase
wall-clock deadline and container memory/disk bounds. These limits do not prove
complete behavioral coverage; quiet reviews remain denied by the client.

Create the encrypted secret interactively, verify the staging deployment, and
only then deploy production:

```sh
npx wrangler secret put RESOLVER_AUTH_TOKEN
npm run deploy
```

Deployment is intentionally not performed by the repository test workflow.
The `durable_object` scheduling policy is a current Cloudflare beta and its
one-way migration constraints require a staging rehearsal before production.

## Staging security verification

The `staging` environment uses `pkgxray-resolver-staging`, the custom hostname
`resolver-staging.pkgxray.ca`, a separate Durable Object namespace, and rate-limit
namespace 731902. It inherits the same runner image and code as production.
Keep its authentication secret separate from production. Containers require
the account's Workers Paid plan; a successful local build does not establish
that the account has this entitlement.

Prepare a random secret of at least 32 bytes in an owner-readable file outside
the repository. For deployment, put that same value in a JSON secrets file
under the `RESOLVER_AUTH_TOKEN` key. Never paste the value into commands, logs,
or source control. Then run:

```sh
npx wrangler whoami
npm run check
npm run test:container
npm run dry-run:staging
npx wrangler deploy --env staging --secrets-file /secure/path/staging-secrets.json
PKGXRAY_STAGING_TOKEN_FILE=/secure/path/staging-token npm run test:staging
```

The live harness only accepts the dedicated staging hostname. It checks method
restrictions, missing/invalid signatures, request-binding tampering, timestamp
expiry, unsupported scenarios, authenticated benign execution, replay rejection,
response integrity, rate limiting, artifact digest mismatch, archive symlinks,
credential canaries, explicit kernel network denial, protected evidence files,
kernel resource limits, output/trace flooding, and the execution deadline.
Packages are created locally but executed only in the disposable sandbox.
The burst test replays an already claimed request ID to avoid allocating extra
containers. Subsequent executions are paced to respect the rate limit.

Results are written to the ignored `staging-results.json`, including check
outcomes, timestamps, and returned image identities, without credentials. A
failure stops the run and exits nonzero. A successful run establishes only the
listed behaviors for the deployed image; it is not an independent escape audit.
Do not treat a dry run or local container result as a live pass.

The manual `resolver staging security` GitHub workflow runs the same harness.
Configure the `resolver-staging` GitHub environment with the staging-only
`PKGXRAY_STAGING_TOKEN` secret, restrict its permitted branches to trusted code,
and run it after each staging deployment. The workflow is not automatically
connected to production publishing. Keep production deployment blocked until
the live report passes and its image matches the intended release. Existing
Windows and Linux isolation CI jobs must also pass for that release commit.

To rehearse a rollback after a successful staging deployment, record its version
with `npx wrangler deployments list --env staging`, deploy a candidate, and use
`npx wrangler rollback <known-good-version> --env staging` if needed. Rerun the
live checks after rollback. Do not change the container scheduling policy as
part of a rollback. With no known-good deployment, leave production undeployed.
