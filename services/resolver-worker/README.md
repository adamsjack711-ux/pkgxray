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

Create the encrypted secret interactively, verify the staging deployment, and
only then deploy production:

```sh
npx wrangler secret put RESOLVER_AUTH_TOKEN
npm run deploy
```

Deployment is intentionally not performed by the repository test workflow.
The `durable_object` scheduling policy is a current Cloudflare beta and its
one-way migration constraints require a staging rehearsal before production.
