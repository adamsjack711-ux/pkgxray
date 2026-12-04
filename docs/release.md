# Release and verification policy

pkgxray follows [semantic versioning and the 1.x compatibility contract](compatibility.md).
Only maintainers publish releases. A pull request, tag, or passing test run is
not itself a release.

## Version selection

- Patch: bug fixes, docs, calibration changes, and better detection, all on a
  stable interface that has not changed.
- Minor: new commands, flags, JSON fields, or supported surfaces.
- Major: a stable CLI, config, JSON, exit-code, or MCP contract that is removed
  or changed in a way that breaks callers.

A patch release can move a package from `SAFE` to `REVIEW` or `BLOCK`, when
detection starts to recognize new evidence. Any such change needs regression
fixtures, a benchmark review, and release notes.

## Candidate versus published version pins

Candidate `package.json`, `server.json` and public MCP service/lockfile versions
track the intended release together. The service's `publishedCliVersion` tracks
the separately verified published npm version. Installation commands, reusable
workflow defaults and public issue-template examples follow that published pin,
not an unpublished candidate. `scripts/lint.js` checks this distinction without
contacting npm; its consistency check is not publication authentication.

The 1.6.0 preparation keeps published commands at verified 1.5.3 until a separate
publication and verification step. Candidate-only source-tree commands may use
`node bin/audit.js`; changing a version does not deploy the public MCP, update
the Registry, approve installation or transfer older evidence to a new build.

## Maintainer checklist

1. Review the complete release diff and update `CHANGELOG.md`.
2. Confirm `package.json` and any registry metadata use the intended version.
3. Run:

   ```bash
   npm test
   node ./benchmark/run.js
   npm run test:docs
   npm run validate:website
   npm pack --dry-run --ignore-scripts
   ```

4. Confirm the benchmark shows zero false blocks, zero full misses, and no drop
   in recall.
5. Look through `npm pack --dry-run --ignore-scripts` for files you did not expect, secrets,
   fixtures, or missing docs.
   Pack the candidate and exercise its packed entrypoints outside the checkout:

   ```bash
   umask 077
   mkdir -p .pack
   COPYFILE_DISABLE=1 npm pack --ignore-scripts --pack-destination .pack
   archive="$(realpath .pack/pkgxray-1.6.0.tgz)"
   chmod 600 "$archive"
   archive_sha256="$(shasum -a 256 "$archive" | cut -d ' ' -f 1)"
   private_output="$(realpath "$(mktemp -d)")"
   node scripts/validate-retained-scanner-package.js --run \
     --archive "$archive" --archive-sha256 "$archive_sha256" \
     --source-root "$(pwd -P)" --source-revision "$(git rev-parse HEAD)" \
     --source-build-id "$(node -p "require('./src/artifact').BUILD_ID")" \
     --output "$private_output/result.json" > "$private_output/stdout.json"
   candidate_unpack_dir="$(mktemp -d)"
   tar -xzf "$archive" -C "$candidate_unpack_dir"
   node scripts/check-packed-runtime.js "$candidate_unpack_dir/package"
   ```

   The retained harness first checks the supplied digest and every archive member
   against tracked source before importing extracted SDK code. It exercises the
   expanded CLI/MCP/SDK suite on those same bytes. The subsequent legacy smoke
   checks Compose, both MCP launchers and inert SAFE/BLOCK evidence. Neither
   installs or executes the inspected fixture. Use the current package version
   in the archive name.
   Always extract into a new directory so files removed from the archive cannot
   survive from a previous check and conceal a packaging regression.
6. Run the release workflow in dry-run mode, and read the result of its
   self-guard on the packed artifact. Manual dispatch is validation-only:
   `dry_run=false` is rejected before tests or packing and cannot publish.
7. Create a release tag that is signed and reviewed. Publish only through the
   protected release workflow.
8. Check the npm package version, the provenance attestation, the registry
   signature, the CLI `--version`, and a fresh `npx` scan of a safe package.
9. If the release includes MCP registry metadata, work through its own checklist
   after you publish to npm. That checklist covers ownership, authentication,
   publication, and the registry API.

Never ship a release by working around failing tests, benchmark gates,
provenance, or review of a protected environment.


## Release privilege and artifact boundaries

The shared `release-validation.yml` pipeline has read-only repository access and no npm credentials or
OIDC permission. It runs tests and both adversarial baseline gates, packs with
`--ignore-scripts`, checks the archive, and records its SHA-256. The separate
`publish` job has no checkout and executes no package scripts. It downloads the
archive from the same workflow run, verifies that digest, and publishes that
exact tarball with `--ignore-scripts --provenance`. Post-publish artifact checks
run in a separate job without publishing credentials. Release-related PRs and
dry runs also download the uploaded archive in `verify-transfer` and compare
its SHA-256 before the publish job can run.

GitHub actions are pinned to commit IDs. Artifact transfer uses the immutable
[GitHub artifact mechanism](https://github.com/actions/upload-artifact), and
[npm accepts a tarball directly](https://docs.npmjs.com/cli/commands/npm-publish/).
The publish job is bound to the protected `npm-release` environment and maps only
`secrets.PKGXRAY_NPM_PUBLISH_TOKEN` to npm's `NODE_AUTH_TOKEN` transport variable.
Provision that distinct secret **only in the environment**, never at repository
or organization scope; do not create a same-named fallback. The legacy repository
`NPM_TOKEN` remains unchanged and is not referenced by this publisher. Validation
and post-publish verification receive neither credential nor secret inheritance.
An absent/empty publishing token fails before `npm publish`, even when provenance
OIDC permission is available; there is no automatic authentication fallback.
Never commit, print or copy private credential values into release evidence.

### Set up the dedicated publishing credential

For the current reviewed publisher, the package owner completes these steps in
their own signed-in browser:

1. On npm, open the profile menu, **Access Tokens**, then **Generate New Token**.
   Name it `pkgxray-release`, select **Read and write (publish and stage)** for
   **only `pkgxray`**, give it no organization access, and select a short expiry
   such as seven days. Enable **Bypass two-factor authentication** for this
   non-interactive publish job. A stage-only token cannot run this publisher.
2. Generate the token and copy it directly into GitHub's
   [repository environments](https://github.com/adamsjack711-ux/pkgxray/settings/environments):
   **npm-release → Environment secrets → Add secret**. Use the exact name
   `PKGXRAY_NPM_PUBLISH_TOKEN` and save the token as its value.
3. Keep the value out of chat, shell arguments, files and release receipts.
   Verify only the secret's name and environment placement. This provisioning
   step leaves the publishing workflow disabled and does not approve publication.

These steps follow npm's [token creation instructions](https://docs.npmjs.com/creating-and-viewing-access-tokens/)
and GitHub's [environment-secret instructions](https://docs.github.com/en/actions/how-tos/write-workflows/choose-what-workflows-do/use-secrets#creating-secrets-for-an-environment).
This short-lived credential serves the current publisher. npm documents removal
of direct publishing through granular access tokens in January 2027; review a
transition to trusted publishing or a staged-release workflow before then.
See [npm's token compatibility policy](https://docs.npmjs.com/about-access-tokens/#direct-publishing-is-being-deprecated).

### Validation boundaries

Protect release refs and workflow changes: job isolation cannot make a malicious
maintainer-approved archive safe. `scripts/verify-release.js` requires a completed
clean OSV check and permits only the deliberately disabled source scan of the
scanner itself. An advisory outage or any other medium/high review finding
fails validation. The post-publish check is mandatory and compares downloaded
archive bytes with the validated SHA-256. Neither check cryptographically
verifies provenance or establishes npm/GitHub source parity; those remain
separate maintainer checks. Dry-run mode validates, uploads and verifies artifact
transfer without publishing. Pull-request events cannot enter the publish job.
The verifier also rejects a GitHub release tag that differs from the package
version, missing or unprotected release-ref context, and an MCP npm descriptor
pointing at another package version. Lint and
the packed-runtime smoke check run in the unprivileged validation job.

The PR-only `release-pr.yml` entrypoint and the separate `release.yml` publishing
entrypoint call the same uncredentialed validation and transfer definition. This
lets the old publishing workflow ID remain disabled while the PR release check
runs; the publishing file no longer triggers on PRs. The unique required context
remains `pkgxray PR release required`. Completion and identity outputs are
exported only after the shared transfer check. No arbitrary refs/artifacts or
secrets are accepted by that workflow. This separation is not permission to
enable publishing or a claim that a hosted run has passed.

The workflow records the digest immediately after its single pack. Before
uploading, it passes that same archive, digest and checkout revision/build to
`validate-retained-scanner-package.js`. Raw result/stdout/stderr files stay in a
new private directory under canonical `RUNNER_TEMP`, outside the checkout;
only the checked tarball is uploaded. The harness rejects non-tracked or
source-mismatched members before SDK import and rechecks inputs after execution.
The legacy packed smoke also checks that recorded digest before extraction.
Transfer and publication reuse the same digest. This does not assume an earlier
Mac archive hash or a fixed member count: npm/OS packlists can differ, but every
member of the actual workflow artifact must satisfy the source-parity checks.
`.pack/*.tgz` is Git-ignored so packing does not itself dirty the source identity.
An actual protected dry run and review of its artifact remain pending; local
workflow-policy tests do not establish that a hosted workflow ran.

### Protected publication environment

The 2026-11-30 read-only inventory found no repository rulesets, no environments,
and an unprotected `main`; that remains a historical snapshot. The 2026-12-03
configuration readback confirmed active main/release-tag protections and the
`npm-release` environment with required owner review, administrator bypass
disabled, and an exact `v1.6.0` deployment-tag policy. Self-review remains allowed
by that owner-review configuration; this is not independent approval evidence.
The source now binds the publish job to that environment. The publishing workflow
remains held/disabled, and the dedicated environment credential still requires
operator provisioning. These source changes neither enable publication nor
provision credentials. Manual runs and pull requests cannot publish, even when
their ref happens to be protected.

GitHub defines [`github.ref_protected`](https://docs.github.com/en/actions/reference/workflows-and-actions/contexts#github-context)
as a boolean indicating configured protections/rulesets for the triggering ref;
for a release event that ref is the release tag. The verifier checks the matching
[`GITHUB_REF`, `GITHUB_REF_TYPE`, `GITHUB_REF_NAME` and `GITHUB_REF_PROTECTED`](https://docs.github.com/en/actions/reference/workflows-and-actions/variables#default-environment-variables).
That signal is necessary, but does not prove a tag signature, review of the
commit/archive, a required reviewer, an approval, or adequate bypass restrictions.

Before enabling publication, re-read the main/release-ref protections and actual
required-review/deployment policy, and provision only the dedicated environment
secret. Confirm that no repository/organization secret shares its name. Secret
placement is an operator requirement: a GitHub secret expression does not attest
its storage origin. Adding an environment label alone is not protection evidence.
Signed-tag verification, final artifact approval and a protected dry run remain
separate pending steps. This workflow change does not alter account settings,
remove the unrelated legacy repository token or configure a new auth provider.

## Coordinate the publication surfaces

The checkout version, published npm version and deployed service revision can
differ while preparing a release. A version bump is not evidence of publication.

1. Finish the candidate checks, record its source/build identity and archive
   SHA-256, and review the complete diff. Keep the changelog entry unreleased
   until publication and retain the existing published installation command.
2. Publish the reviewed archive through the release workflow. Verify downloaded
   bytes, npm version/provenance and a fresh installed-package scan before
   advancing installation examples.
3. Publish the matching MCP Registry descriptor using
   [its publication checklist](mcp-registry.md). A remote URL in that descriptor
   does not deploy or upgrade the hosted Worker.
4. Update the README/reference and website's **published CLI** command to the
   verified npm version, together with the tests that pin those commands. Keep
   recorded scan receipts, dates and scanner versions unchanged. Run docs and
   website checks, then synchronize the website deploy mirror from this repo
   as described in [website/README.md](../website/README.md).
5. In `services/public-mcp/package.json`, advance `publishedCliVersion` only
   after npm verification. The service's own `version` must match the root
   scanner version; its build generates the protocol/health version from that
   identity and keeps the suggested npm install version separate. Run the
   service unit, local HTTP integration and dry-run build checks before any
   deployment. After deployment, verify `/health`, MCP initialization and the
   existing live smoke checks, recording the actual deployed revision.

Each publish/deploy step is a separate external action. Preparation and passing
local checks do not establish that npm, the Registry, the website or the hosted
MCP endpoint has changed. Record pending surfaces in the release handoff.

## Supported releases

Security fixes go to the latest released `1.x` version on `main`. Upgrade before
you report a vulnerability. See [SECURITY.md](../SECURITY.md) for private
reporting and scope.

### Current local candidate checkpoints

The frozen source `2fbb7cec17bc9aeb21c784cc6699bc2efc013a73` has runtime
`db7fc43abcd959090cdbd5673cad65a708840694159ed3d6cf2db4e4cccc3ef1`. Its
[retained package check](../validation/packed-db7-current-2026-11-30/README.md)
verified every member against Git before running the expanded CLI/MCP/SDK suite.
The [published-version restoration check](../validation/published-153-db7-restoration-2026-11-30/README.md)
then selected the exact published 1.5.3 archive, that candidate, and the same
published archive. Complete common-interface reports and policy outputs matched
after restoration; adapter availability was absent, present, then absent.

These local checks do not establish a protected hosted run, a signed/reviewed
release tag, publisher provenance, npm publication, deployment or production
rollback. They do not transfer previous original-case results to this runtime.
The [full Linux matrix](../validation/linux-full-suite-db7-2026-11-30/README.md),
[same-archive Linux checks](../validation/linux-retained-db7-2026-11-30/README.md),
[Python supplement](../validation/linux-python-readers-supplement-db7-2026-11-30/README.md)
and [local maintainer gates](../validation/db7-local-release-gates-2026-11-30/README.md)
now have separate completed receipts. Archive/OSV precheck, protected hosted
validation and publication evidence remain separate requirements. Release
maturity remains unchanged.
