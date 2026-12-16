# Changelog

## Unreleased — 1.6.0 candidate: expanded static scan surfaces

This is an unpublished candidate, not a release or installation approval.
Published installation examples remain pinned to verified npm 1.5.3. The minor
version follows the additive-command/surface [release policy](docs/release.md).

- Add bounded local Actions, skills/plugin, Rust/Go and before/after VSIX scans
  across CLI and opt-in local MCP, plus wheel selection and RECORD verification.
- Add exact Cargo/Go checksum-bound artifact inspection and a separate POSIX
  root-Action SDK requiring an externally supplied archive digest and raw Git
  proof. Local selected-source proof is SDK-only; it is not a CLI/MCP proof or
  remote acquisition override. No publisher authentication is inferred.
- Connect bounded Actions configuration/input flows, literal shell envelopes,
  Go source patterns and typed Rust build/procedural-macro/CFG flows. Unknown
  syntax, external/native behavior, unresolved dependencies and resource gaps
  remain explicit; these are conditional source facts, not execution proofs.
- Link supported workflow secret-context environment mappings and same-step
  aliases to explicit curl body/header templates. Reserved bindings and unknown
  shell syntax abstain; no runtime secret, grant or transmission is resolved.
- Offer original-source-only advisory Jev review and keyless preview for the
  experimental surfaces. Their complete static report and freshly calculated
  authorization remain unchanged; no model response can authorize installation.
- Preserve the published 1.5.2/1.5.3 modular auditor and CLI refactors, Jev guard
  integration, credential/flow and lexer/bypass fixes, fail-closed policy and
  recheck behavior, and npm archive paths containing spaces or punctuation.
- Keep platform, CLI/MCP roots, source-JSON privacy and SDK-only boundaries in
  the prospective [surface matrix](docs/scan-surfaces.md#candidate-platform-and-interface-matrix)
  and [operator runbook](docs/experimental/actions-cargo-operations.md).
- Make manual release runs validation-only, require matching protected-tag
  context for release publication, and check the workflow's same packed archive
  through the retained CLI/MCP/SDK harness before upload. Actual protection,
  credential scoping, signed-tag review and a protected dry run remain pending.

The [unchanged maturity rubric](docs/experimental/maturity-target.md) and
[frozen evidence index](validation/README.md) remain scoped snapshots. A version
bump, synthetic test, packed smoke or prior-source result grants no maturity
point, malware-detection accuracy claim or publication status to this candidate.
All expanded surfaces retain false installation authority and unsupported
behavior/graph holds; blocking evidence remains blocking.

## 1.5.3 (2026-11-30) — fail-closed checks and npm archive paths

In an OSV advisory replay, Package X-Ray 1.5.2 returned BLOCK for all 3,382 known Shai-Hulud versions tested.

The published 1.5.2 scanner API replayed recorded OSV findings against synthetic manifests. It returned BLOCK for all 3,382 OSV-listed versions and for 0 of 1,083 neighbouring versions with no OSV finding. Those neighbours were not independently verified clean, and 132 listed versions had no eligible comparison. With package identity alone and no advisory evidence, all 3,382 returned SAFE in this replay. This verifies advisory matching; it did not test package contents, unknown-malware detection, or whether the install gate stopped a real install.

The advisory replay is separate from the published 1.5.2 fail-closed regression failures (15 of 22 checks failed). Version 1.5.3 includes PR #139:

- Keep unchecked vulnerability results at REVIEW and preserve guard decisions and mandatory holds across CLI and MCP scans.
- Return nonzero for BLOCK without a baseline and fail closed when recheck evaluations are unavailable.
- Pass the loaded policy to scans, warn when configuration weakens failure policy, and pin the Action scan-error policy to fail-closed.
- Use npm file-path specs for approved local archives so spaces and literal percent characters survive npm resolution. Preserve integrity verification, lifecycle disabling and promotion checks.

The published npm package, hosted MCP service and MCP Registry descriptor are verified; publication evidence is in `validation/release-1.5.3-2026-11-30/`. The separate Windows archive test remains unverified on Windows.

## 1.5.2 (2026-11-29) — detection engine refactor

- Split the static auditor into focused modules while preserving its public API, reports and verdicts.
- Reuse per-file detection views and syntax trees, and reduce repeated normalization, domain matching and flow-state copying work.
- Regenerate the browser and hosted MCP engines with the modular auditor.
- Keep the GitHub Action threshold policy independent of workspace CLI exit policy.

## 1.5.1 (2026-11-29) — clearer first-run results

- Explain incomplete source coverage using its actual reasons rather than implying
  package.json is missing. Coverage holds and verdicts remain enforced.
- Replace the obsolete first-run demo with captured 1.4.0 SAFE, REVIEW and BLOCK
  results; lead setup with the no-key MCP endpoint and document hosted processing.

## 1.5.0 (2026-11-29) — experimental signed npm dependency bundles

- Add `pkgxray bundle prepare`, `verify`, `install` and `build`, retaining the standalone entrypoint.
- Export versioned Ed25519 manifests binding project/lock inputs, complete supported dependency sets, archive digests, scanner/policy identity and existing approval receipts.
- Verify independent signer trust, expiry, revocation and current local policy before offline staged installation; keep lifecycle scripts disabled and verify installed bytes before promotion.
- Validate npm semver ranges against nearest pinned lockfile versions without resolving new versions; vendor npm node-semver 7.8.5 with ISC license and file-digest inventory.
- Keep Jev explicitly opted in and advisory, with locally redacted excerpts and scanner-grounded references; never use model output as signing or installation authority.
- Document the one-runner pilot, unsupported cases and offline revocation limits. Retain frozen acceptance contracts and measured baseline/candidate results.


## 1.4.0 (2026-11-29) — optional advisory integration

Adds an experimental Jev advisory for users who explicitly enable it. It needs
a TypeSafe key, sends selected source to their API, and never changes verdicts.
Default scans continue to use the local engine.

<details>
<summary>Implementation details</summary>

- Exclude the configured API key from Jev source/filename uploads, expand
  credential exclusions, reject invalid header keys, and prevent FIFO key-file
  hangs with nonblocking opens and bounded reads. Add security regressions.

- Prioritize instruction-like spans and share the excerpt budget across files;
  report exact omitted ranges, unique coverage bytes and excluded sensitive
  files. Keep the eight-excerpt/16 KiB source budget and static verdicts unchanged.
- Isolate each Jev excerpt in its own bounded request, retain partial usage on
  failure, and preview the exact individual payloads without exposing source
  through MCP. Add regressions for known sampling misses and upload minimization.

- Add experimental hosted prompt-injection classification to CLI guard/evidence
  scans and opt-in MCP calls. Preview uploads without contacting TypeSafe. Jev
  results never affect static verdicts, approvals, promotion, or exit codes.

</details>

## 1.3.0 (2026-11-24) — Compose, evidence review, and runtime guards

- Add advisory, evidence-bound review plans to guard CLI and MCP output, with mandatory blockers and bounded retry guidance; plans never approve installation.
- Compare fresh upgrade findings without hiding incomplete candidates or claiming absence when coverage is incomplete.
- Add trusted-base, read-only Compose pull-request reports with bounded inputs and escaped findings.
- Add opt-in `mcp-proxy --guard-secrets` to block later transfer of explicitly labelled credentials observed in the same proxy session, including URL/Base64 forms.
- Preserve recognized source-check status in MCP responses while keeping raw source excerpts redacted.
- Add real stdio MCP smoke checks and bounded concurrency validation; fixture throughput is not package-download throughput.

### Compose integration

- Import the JavaScript Compose Ray engine, history, tests, examples and research into `components/compose`.
- Add `pkgxray compose` and `pkgxray-compose`, using the bundled scanner by default.
- Add opt-in local MCP `analyze_package_composition`, with approved filesystem roots, bounded worker execution and cancellation.
- Preserve package blocks and explicit partial-coverage REVIEW results; no installation approvals are issued.
- Include component runtime code in package archives/build identity and run its tests in the main CI matrix.

### Approval and shared-scan consolidation

Reconciles the existing hardening work with main at `8d73ac3`, including
the opt-in VM runner, read-only MCP guard and mandatory coverage/provenance holds.

- Add caller-scoped Proceed/Decline for eligible reviews held under the default
  policy, bound to artifact bytes, policy, scanner build and requested action.
  Preserve explicit `allow-review` and proxy `warn`/`allow` policy handling for
  ordinary reviews; mandatory checks and receipt validation remain enforced.
  Share immutable static analysis through bounded queues without sharing choices.
- Revoke stale proxy delivery approvals after changed administrator rechecks,
  reject stale scanner builds, and prevent in-flight scans from restoring old
  cache entries. Preserve the same developer's choice for unchanged reviews.
- Propagate MCP cancellation through lockfile audits and triage, check it at
  the decision-file commit point, and escape terminal controls in the local
  folder-report example. Add regression coverage for all four audit findings.
- Reject malformed route encodings at the cache HTTP boundary instead of letting
  an async listener rejection terminate the process. Bound cache upstream JSON
  and tarball transfers with total deadlines, including slow-drip and aborted
  responses.
- Enforce the cache disk ceiling with per-directory byte reservations. Oversized
  artifacts, concurrent distinct tarballs, and repository metadata now bypass
  persistence instead of racing or writing past the configured quota.
- Close credential-export detection bypasses using dynamic imports and
  constant-computed module or method names built with template literals,
  string transforms, array joins, and array reversal.
- Close SAFE credential-export gaps across common HTTP clients, HTTP/2, UDP,
  WebSockets, Promise/timer/EventEmitter handoffs, and alternate built-in module
  loaders. The added flow rules require an identified runtime/module and retain
  paired benign controls to limit review noise.
- Retain an acquired archive until shared scan work finishes, including when
  its original caller disconnects. Release queued/rejected scan resources.
- Keep proxy session tokens out of metadata and passthrough requests; bound
  review request bodies by bytes and total elapsed time.
- Preserve VM operator opt-in on direct MCP calls and cancellation checks at
  the final proxy delivery boundary.

Compatibility: under proxy `reviewPolicy: block`, pending artifact reviews
return HTTP 409 and a session-bound review ID. Artifact verdict headers use
SAFE/UNSAFE/PENDING; JSON retains the underlying scan decision. A bare npm client cannot approve a pending review.
See [the review contract](docs/review-contract.md) before adopting this change.

## 1.2.1 (2026-10-13) — detector accuracy and scale hardening

- Block literal remote dynamic imports, concealed global-eval and encoded
  `child_process` launchers, wallet/cloud credential reads, and install-time
  download-to-interpreter pipelines; add paired malicious/benign regression
  fixtures for every new high-confidence rule.
- Discover split Node/npm installations without executing PATH candidates;
  authenticate the resolved target as npm's own `npm-cli.js` and reject
  project-local shims.
- Accept Sigstore-authenticated reusable GitHub Actions workflows when they are
  bound to the package's declared repository and exact ref; retain issuer,
  transparency-log, signature and artifact-digest verification.
- Remove top-1,000 false blocks caused by bundled web3 executors, current-package
  npm ownership checks, and cross-repository reusable publishing workflows.
- Report at-scale child deadlines as timeouts instead of ambiguous no-JSON
  errors and terminate the full audit process group, retaining honest incomplete
  scan accounting without orphaned tar or verifier children under load.
- Replace quadratic whole-namespace joins for generated export barrels with
  incremental taint aggregation, preventing multi-gigabyte heap exhaustion on
  packages with thousands of named exports.
- Give the expanded full test suite a four-minute global ceiling (still below
  CI's five-minute job limit) so bounded integration tests are not interrupted
  by the former three-minute wrapper deadline.
- Correct the README's stale Express SAFE demo, synchronize active setup
  examples with `pkgxray@1.2.1`, and make contributor test commands canonical.

- Add bounded, pinned third-party static corpus evaluation without executing or
  retaining malware. Eight historical npm samples produced seven REVIEW holds
  and one extraction-limit refusal. Four hash-pinned benign controls produced
  three SAFE and one REVIEW verdict; report hold/block and benign review metrics
  separately from synthetic regression benchmarks, without an accuracy claim.
- Reject traversal and suffix paths in parsed GitHub repository identities before
  they become API paths or cache keys. Cover metadata failure modes, tarball
  inventory and both subset-extraction paths with focused acquisition tests.
- Bound cache and registry-proxy HTTP work across redirects, interrupted bodies,
  slow responses and disconnected clients; strip conflicting framing headers
  when rewriting metadata and isolate tarball deduplication by cache directory.
- Require filesystem and network confinement before canary execution. Remove
  environment-only and shared-network fallbacks; narrow native filesystem and
  capture-network grants. Add explicit MCP sandbox network capability.
- Refuse malformed or unknown Hookshot verdicts and incomplete MCP manifests;
  protect runtime result screening from request-ID collisions and retain
  file-edit review holds.
- Authenticate npm provenance with an installed maintained Sigstore verifier,
  bind identities and strong digests to acquired bytes, and add operator
  `PKGXRAY_REQUIRE_PROVENANCE=1` enforcement across guard, proxy and installer.
  Unverified claims remain informational; verified origin never clears malware.

- Separate artifact approvals from deny-only holds in the example registry proxy. Reuse unresolved holds for five minutes and scanner failures for a one-minute retry delay without releasing bytes; expire or invalidate them when artifact/scanner/policy context changes. Preserve findings, retire superseded approvals, include holds in admin refreshes, and keep cache hits independent of scan queue capacity.
- Preserve MCP runtime CLI policy modes independently of package approval policy. `mcp-proxy --policy strict` now holds review calls as requested; invalid runtime policy values are rejected. Add a real CLI regression with 18 allowed calls, one block and one review sent concurrently.
- Hold REVIEW archives by default in the example registry proxy. Share concurrent scans only for matching artifact bytes, package identity and policy context; limit active/queued scans and queue wait time. Fresh bound approvals bypass the scan queue. Explicit warn/allow settings remain opt-in.
- Model default-exported JavaScript function declarations without an unsupported-syntax review. Preserve named function/class exports and keep default and named exports together through imports and named re-exports.
- Retain dormant-body inspection and coverage holds for unsupported semantics. The existing benign registry-URL reader calibration case now returns SAFE instead of an unnecessary flow-analysis REVIEW; challenge and former-holdout baselines are unchanged.

## 1.2.0 — 2026-09-25 — Enforced installs and security hardening

This release adds artifact-bound npm installs, broader static analysis and
optional MCP process confinement. Cached version-1 approvals must be rescanned.
Incomplete behavioral coverage now requires review; a SAFE verdict is not a
guarantee of harmlessness.

- Fix Windows tar listing line endings and preserve corpus/parser bytes across checkouts.
- Exercise hosted Node installations with explicit sandbox read grants in CI.
- Validate release artifact upload/download and its digest on release PRs and dry runs.

- Remediate the September 23 audit: unify MCP path authorization and runtime option allowlists; remove temporary MCP staging after scans.
- Preserve abstract aliases and branch/try/closure effects with bounded graph snapshots and joins. Unsupported runtime syntax now reports lexical-only coverage; eight additional benign challenge cases intentionally require review (historical baseline retained).
- Add version-2 approval authorization with mandatory coverage holds, enforced by the registry proxy and installer; include all nested runtime/parser files in build identity. Legacy approvals must be rescanned.
- Enforce MCP server metadata pin drift and pin-store failures; bound queues, outstanding/held calls, manifests and timing storage.
- Share connection-bound address checks across downloads and MCP HTTP operations, and bound HTTP/cache acquisition time and bytes end-to-end.
- Make release advisory verification and published-archive digest matching mandatory; no blanket REVIEW or post-publish failure exception.

- Reject links and special files in npm/GitHub archives and verify extracted trees before scanning.
- Inspect JavaScript class bodies and additional socket, subprocess, reflection and Bun environment flows; report unmodeled executable syntax as REVIEW.
- Add unmutable Python behavioral-coverage REVIEW findings and prevent behavioral gaps from passing guard or evidence CLI `allow-review`. Four benign Python challenge cases now explicitly require review; corpus labels are unchanged.
- Screen MCP resource-link descriptions, media/resource metadata and initialization instructions within shared budgets; strict mode withholds REVIEW results.
- Use explicit cross-platform test discovery for core and example tests. Clarify unchanged-manifest behavior limits and binary result exclusions.
- Close array/Map alias and promise-constructor flow gaps that could incorrectly allow credential export or fetched-code execution.
- Scan MCP output schemas, annotations, icons, extension metadata, textual blobs, SVG bodies and non-tool responses; include the expanded tool surface in drift pins.
- Reject extracted control-character filenames while allowing ordinary regular filenames containing link-like text.

- Add pinned, MIT-licensed Acorn parsing and bounded scope/assignment/local-module flow analysis. Catch the remaining frozen template, reassignment, request-alias, remote-import and cross-file cases; tokenize shell credential uploads. Emit REVIEW on flow budgets, cycles and missing local modules.
- Add opt-in `mcp-proxy --sandbox`, read/write path grants, isolated temporary HOME and denied networking. macOS confinement is tested; Linux bubblewrap setup fails closed and has a new mandatory native CI check pending execution.
- Preserve all corpus labels and historical results. Current challenge/former-holdout diagnostics have zero SAFE misses or benign false blocks; the ten newly caught cases are REVIEW. Add third-party parser provenance and browser license attribution.

- Isolate authenticated cache metadata from anonymous and other authenticated clients; bypass shared storage/deduplication and retire the old mixed-trust metadata directory.

- Scrub MCP proxy child environments by default; add repeatable `--env NAME` opt-ins and controlled launcher resolution. Pause host input when the child exits.
- Pin cache upstream origins and validate actual DNS answers on every connection; reject unsafe redirects in metadata, cached tarballs and live streams. Private/HTTP upstreams require `--allow-private-upstream`.
- Separate release validation, publishing and verification jobs; disable lifecycle scripts and publish the exact checked archive after SHA-256 verification.
- Recognize flat credential destructuring and literal environment reflection. Challenge SAFE misses fall from 12 to 6; the former holdout retains 4 misses and benign reviews fall from 3 to 2. These are synthetic corpus results, not real-world accuracy estimates.
- Replace a literal NUL in the MCP pin validator with its equivalent escape, allowing source inventory to inspect that module as text.

- Add 180 paired adversarial cases plus a frozen 20-case internal holdout, preserved before/after results, and per-case regression gates. Keep known SAFE misses and benign overflags visible.
- Surface modeled credential exports and remote VM execution as REVIEW using bounded lexical hints; synchronize browser behavior across all 270 calibration/challenge fixtures.

- Add `pkgxray install` for npm lockfile v2/v3: approve exact archives, install offline with lifecycle scripts disabled, verify installed file hashes, and preserve the previous tree for rollback. Reject unsupported sources, incomplete approvals, changed inputs and unexpected installed bytes.

- Bind npm archive scan receipts to SHA-256, manifest identity, scanner source build, policy fingerprint and check completion. Add `guard --archive --integrity --receipt-only`.
- Preserve npm lockfile download URLs and SRI hashes for deep scans; missing or conflicting identities produce REVIEW.
- Hold proxy tarballs until that exact snapshot is approved. Reject unbound receipts, incomplete checks and stale refresh failures; invalidate cache approvals on byte/build/policy changes.

- Inventory artifact files before source selection; prioritize declared entrypoints and literal local imports regardless of extension, with bounded resolution and explicit gaps for missing or binary targets.
- Fold direct-dependency findings into the final report before policy and promotion. Check exact pins only; ranges, non-registry sources and failed requests remain REVIEW.
- Scan JSON-RPC error messages/data and decoded structured-result strings, preserving clean errors and withholding poisoned errors.
- Include an assessment record with engine version, artifact identity, effective policy fingerprint and per-check completion states.

- Close MCP proxy sessions on oversized frames; withhold results beyond the text inspection budget, including embedded resource text.
- Report source collection coverage and prevent unread or truncated code from silently clearing a package.
- Apply guard configuration before promotion and share the final decision helper across adapters.
- Treat failed deep scans as REVIEW, preserving existing BLOCK decisions; expose scan scope in lockfile output.
- Bound registry/OSV requests and archive subprocesses with shared resource-limit helpers.
- Clarify browser policy limitations, PyPI coverage, and deep-scan modes.
- Refresh the browser engine and fix base64 decoding without Node globals; check browser/Node verdict and finding parity across the calibration corpus.


**In plain terms:** an OSV outage used to switch pkgxray off. If the
vulnerability database was unreachable — a real outage, a rate limit, a
corporate proxy, an air-gapped box — the guard threw away the **entire** static
scan and returned a bare `REVIEW` with no findings. Now the local analysis runs
regardless, and the report says plainly that the CVE check is the one thing
missing.

### Fixed
- **An unreachable OSV no longer disables the static engine.** The OSV precheck
  in `guardExtension` was an unguarded `await`, and it runs *before* the tarball
  download and source collection (both gated on its result), so any network
  failure unwound the whole guard before a single byte of package code was read.
  Every other network fetch in that pipeline (GitHub metadata, provenance,
  dependency scan) already degraded gracefully; this one now matches. Impact was
  not theoretical: with OSV down, a package carrying a credential-exfil payload
  returned `REVIEW` with zero findings under the default policy, and — because
  the abort routed through `scanErrorPolicy` — **`SAFE`, exit 0, under
  `fail-open`**. Both now return `BLOCK`, exit 2, on the static evidence alone.
- **Missing CVE data is now cited, not silently implied clean.** A failed lookup
  adds an INFO `vulnerability-data-unavailable` finding naming the underlying
  error, and docks the `evidenceCompleteness` parameter. `vulnerabilityPrecheck`
  in the JSON output gained `completed` and `error`, so a consumer reading
  `vulnerabilityCount: 0` can distinguish "OSV said clean" from "OSV never
  answered".
- **Verdict floor is policy-driven, not hardcoded.** A scan gap floors a clean
  result at `REVIEW` under the default `fail-closed` (calling it safe would
  assert a check that never ran) and leaves it alone under `fail-open`. A
  `BLOCK` always stands. The floor is re-applied after the CLI and MCP surfaces
  re-derive their decision from the adjusted report — the seam where it was
  otherwise dropped. An explicit pinned allowlist entry still wins.
- **MCP guard hardening.** The server now pins `scanErrorPolicy` from its own
  config *after* spreading caller arguments, so a calling agent can't pass
  `scanErrorPolicy: "fail-open"` to talk the server out of a scan-gap review.
- **Stale `User-Agent` strings.** Four modules had independently drifted
  (`pkgxray/0.6.0`, `0.9.0`, `0.10.0`) on a 1.1.0 package; all now derive from
  `package.json`.

### Added
- `--no-vulnerability-check` is documented in `--help`. It was already
  implemented but undiscoverable. It skips the OSV lookup outright for
  offline/air-gapped runs — not needed merely because OSV is unreachable, since
  the static scan now completes on its own.

## 1.1.0 — 2026-08-05 — PyPI ecosystem support

**In plain terms:** pkgxray now scans **Python packages**, not just npm. Point it
at a Python lockfile or a `pypi:` package and it runs the same engine — OSV,
quarantined download, behavioral scan, cited verdict.

### What changed
- **Python manifests.** `pkgxray audit` now accepts `requirements.txt`,
  `poetry.lock`, `Pipfile.lock`, and `pyproject.toml`, resolving each to
  PEP 503-normalized `name@version` deps and querying OSV's `PyPI` ecosystem.
  Exact pins are vetted; ranges / VCS / URL / editable installs are surfaced as
  unresolved rather than counted safe.
- **`pypi:` guard.** `pkgxray guard pypi:name@version` stages the source
  distribution (a `.tar.gz`, reusing the npm download + integrity-verify +
  extraction path), pinned to `files.pythonhosted.org`, and runs the full
  behavioral audit. Wheel-only versions get a metadata-only audit.
- **PyPI registry client** (`src/pypi.js`) — package existence (a name PyPI
  never published is the hallucinated/slopsquat signal), version list, and
  metadata mapped onto the same evidence contract the heuristics already use
  (`project_urls`→repository, `ownership.roles`→maintainers, `yanked`→deprecated).
- **`setup.py` / `pyproject.toml` install-hook detection.** `pip install` of an
  sdist executes `setup.py`; pkgxray blocks the dropper shape (dynamic exec over
  a decoded or network-fetched payload) and flags generic install-time execution
  (subprocess / custom `cmdclass` / in-tree `backend-path`) for review.
- **`recheck` monitors PyPI lockfiles.** `pkgxray recheck requirements.txt`
  now builds `pypi:` guard refs and pre-vets newer versions with a real PEP 440
  comparator (`src/pep440.js`) — epochs, pre/post/dev ordering — instead of
  mis-ordering PyPI versions through the semver path. npm lockfiles are
  unaffected.
- **Behavioral engine scoped to the languages it models.** The shared
  JS-primitive behavioral detectors (env-harvest+network, dynamic-require,
  persistence, credential-access, …) are calibrated for JavaScript and
  false-fire on ordinary Python — a `os.environ` read read as a token-harvest, a
  lexer's `.bashrc` filename string as an rc-file write. A top-1000 PyPI scan
  measured a 7.9% heuristic false-block rate driven entirely by these detectors
  on `.py`. They now skip source in a language the engine doesn't model (Python);
  a Python sdist is audited by the `setup.py`/`pyproject` install-hook detectors,
  OSV, metadata/governance, and the language-neutral checks (prompt-injection,
  hidden-unicode) — which still run on every file. A `.py` a lifecycle script
  actually executes is not skipped. **npm scanning is byte-for-byte unchanged**
  (npm ships behavioral payloads in `.js`/`.sh`/`.gyp`, none of which are
  gated). Deep per-`.py` behavioral parity is tracked for a later release.
- **PyPI calibration.** A committed PyPI benchmark cohort (5 malicious sdist
  droppers + 7 benign shapes) is gated in CI alongside the npm corpus, and
  `scripts/validate-at-scale.js --ecosystem pypi` proves 0 heuristic false blocks
  across the top-1000 most-downloaded PyPI packages — the same regression-gated
  bar the npm claim rests on.
- **No detection change for npm.** The shared behavioral engine is untouched for
  npm; ecosystem is threaded file-level from the manifest format. 50 new tests.

## 1.0.6 (2026-07-30) — detection for the 2026 worm playbook

**In plain terms:** the first engine release since 1.0.1. Four new detector
bands close gaps that the 2025-26 npm worm families (Shai-Hulud and its
Mini/2.0 descendants, and the Sapphire Sleet campaigns against Axios and
Mastra) walked straight through, plus a fifth signal that reports without
gating. **Some packages that previously scanned as `safe` or bare `review` will
now be `block` or carry cited evidence** — see the severity policy in
[docs/reference.md](docs/reference.md).

This release also fixes two bugs that had shipped in every prior version and
only became visible once CI started running on Windows: `guard` could not scan a
local directory by absolute path there, and the MCP server leaked absolute paths
in its error replies. See **Windows fixes** below.

### What changed

- **New `cloud-metadata-access` band.** Reads of the cloud instance-metadata
  service (AWS/ECS link-local, GCP `metadata.google.internal`, the Azure token
  path) and of managed secret stores (Secrets Manager, Secret Manager, Key
  Vault, Vault) are now detected. Blocks from install-time code or next to an
  exfiltration sink; reviews when runtime code forwards the result to a second
  host. Harvesting host IAM credentials is the credential-theft step of the
  Shai-Hulud family, which previously produced no finding at all.
  **This band deliberately does not fire on cloud SDKs** — reading IMDS and
  returning the result is how ambient credentials are supposed to work, so a
  provider like `@aws-sdk/credential-provider-imds` still scans `safe`. A new
  benign fixture guards that line.
- **New `ci-workflow-injection` band.** Writing a CI/CD workflow
  (`.github/workflows/`, GitLab, CircleCI, Azure Pipelines, Jenkins) into the
  consuming repository is now detected. An injected workflow runs on the next
  push with the repository's secrets in scope — repository-level persistence
  that the existing shell-profile / crontab / launchd / Run-key checks stopped
  short of. Blocks from install-time code; a project scaffolder invoked on
  purpose reviews rather than blocks, mirroring how shell-completion installers
  are already treated.
- **New `self-deleting-dropper` band.** A script that unlinks its own file is
  anti-forensic cleanup — the shape used by the `easy-day-js` dropper in the
  Mastra compromise. Blocks when an install-time script deletes itself after
  fetching or executing a payload; reviews otherwise.
- **New `registry-self-publish` band.** Publishing to the registry from package
  code is the primitive that turned one compromised account into Shai-Hulud's
  796 packages. It is also what every release tool does, so the primitive alone
  is never the signal: this blocks only when the publish runs from install-time
  code, or when the code first asks the registry *which* packages the current
  credentials can reach — target selection by something that doesn't know whose
  account it landed in. `semantic-release`-style publishers and a `release` npm
  script both stay `safe`, with a benign fixture holding that line.
- **New `metadata-mimicry` signal, deliberately info-only.** Reports when a
  package publishes under a name that disagrees with its declared repository
  while running a consumer install hook — the manifest-copying that let
  `easy-day-js` pass review in the Mastra compromise. It is recorded as
  evidence and **never changes a verdict**; see the note below for why it
  cannot safely do more.
- **Callback-style download-then-execute is now caught.** The promise forms
  (`eval(await fetch(…))`, `.then(eval)`) were covered, but the older
  `res.on("end", () => new Function(body)())` accumulator was not — which left
  the unobfuscated Mastra dropper shape citing nothing but generic
  code-execution. Anchored on a stream-end handler so an ordinary JSON
  accumulator does not qualify.
- **Eight new calibration fixtures** (four malicious, four benign), all modeled
  on published advisories. The corpus is now 58 cases — 25 malicious, 33 benign
  — with **0 false blocks and 0 missed detections** at 100% block precision.
  Block recall is 96.0%: the single non-blocking malicious case is a bare
  `curl | sh` to an unknown host, deliberately routed to `review` by the
  download-then-execute severity policy and marked `knownUnderflag` in the
  fixture. It is a policy decision, not a miss — `full misses` is 0, which is
  the number that matters.
- **Fixed a quadratic-backtracking regex** in the new secret-store rule that
  cost 47s on the de-obfuscation perf fixture. The variable-length hostname run
  is now bounded; scan time is back at baseline.

### Calibration fixes found by self-scan

Running the new bands against pkgxray's own source caught two defects before
release; both now have regression tests.

- **Comments no longer trigger the new bands.** The metadata IP is quoted
  constantly in SSRF-defense code and in the comments explaining why it is
  blocked — pkgxray's own network guards do exactly that and self-scanned as
  three HIGH findings. The new detectors now match comment-stripped text, the
  same treatment the exfil-destination check already used.
- **"Install-time" now means hooks npm runs automatically.** Reachability was
  being computed from *every* `scripts` entry, so a file reached only by
  `npm test` or `npm run build` counted as install-time. The new bands key off
  a strict `preinstall`/`install`/`postinstall`/`prepack`/`prepare` seed set;
  a build script that reads instance metadata reviews rather than blocks.

### Why metadata-mimicry does not block

Worth recording, because it looks like a solvable problem and is not. Packages
disagree with their repository name constantly and legitimately: monorepos
(`react-dom` → facebook/react, `@types/node` → DefinitelyTyped,
`lodash.debounce` → lodash) and multi-artifact repos (`@sentry/cli` →
getsentry/sentry-cli). Every relation test that keeps `@sentry/cli` clean —
separator-insensitive containment being the obvious one — **also** matches
`easy-day-js` against `dayjs`, because a convincing typosquat is by
construction shaped exactly like a legitimate variant. Separating them needs
data the static engine does not have: who actually publishes the package versus
who owns the linked repository. So the discrepancy is surfaced as evidence for
the human reading a review, and the behavioral bands carry the verdict — which
they do, since a dropper still has to fetch, execute, or obfuscate.

### Windows fixes

CI ran only on Linux until this release, so several documented behaviors were
asserted by prose alone. Adding `windows-latest` and `macos-latest` to the test
matrix surfaced two bugs that had shipped in every prior version. Both are the
same root cause — path logic that assumed POSIX — and both now carry regression
tests that fail on Linux if they return, since a POSIX-shaped assertion is
exactly why they survived.

- **`guard` now accepts a Windows absolute path.** Deciding "is this a
  filesystem path?" was `reference.startsWith("/")`, which no Windows path
  satisfies, so `pkgxray guard C:\some\dir` fell through to the npm branch and
  asked the registry for a package literally named `C:\Users\…`. Scanning a
  local directory by absolute path never worked on Windows. Now uses
  `path.isAbsolute`, which is byte-identical to the old check on POSIX and also
  covers drive-letter and UNC roots.
- **The MCP server no longer leaks Windows paths in errors.** Error replies are
  scrubbed so a possibly-hostile caller cannot map the operator's filesystem,
  but both scrub patterns keyed on a leading `/`. On Windows the full path went
  back untouched — user profile and temp directory included. Drive-letter and
  UNC paths are now redacted the same way, keeping the basename for context.
  **If you run the MCP server on Windows, this is an information-disclosure fix,
  not a cosmetic one.**
- **Verdicts are confirmed identical across platforms.** The calibration
  benchmark now runs on Windows and macOS as well as Linux, with the same
  0 false blocks and 0 misses. Two macOS `sandbox-exec` tests — which back the
  canary threat model's claim that macOS is the only tier denying non-loopback
  egress at the OS boundary — executed for the first time in the project's
  history, and pass.

### Notes

- No CLI, JSON-schema, configuration, exit-code, or MCP contract changed. The
  new categories appear in `findings[].category` and `riskBands[]`, which
  the [compatibility policy](docs/compatibility.md) permits in a patch release
  (detection may become stricter as signatures improve).
- `maintainer/design/evasion-triage.md` listed the F4 bulk-env spread gap as open; it
  was closed by `BULK_ENV_CLONE_REGEXES` and the row is now marked accordingly.
- Windows and macOS are now blocking CI gates, not advisory ones. A handful of
  tests are skipped there for reasons recorded inline — POSIX mode bits, AF_UNIX
  path sockets, and control bytes in filenames have no Windows equivalent — and
  each notes why no behavior is left unasserted.

## 1.0.5 (2026-07-27) — accuracy & docs cleanup

**In plain terms:** a documentation, website, and CLI-clarity release. **No
detection, dependency, or verdict behavior changed** — same engine as 1.0.4.

### What changed
- **Execution wording is now precise everywhere.** Absolute "never executes
  untrusted code" claims are scoped to the default static path, since the opt-in
  `canary` deliberately executes package code in a sandbox. `pkgxray --help` is
  regrouped (Common / Evidence / Advanced) and the canary line states plainly
  that it EXECUTES untrusted package code and needs `--yes-run-untrusted-code`.
- **Calibration pages reconciled.** The 5,000-package denominator is described
  the same way on every page (top-1000 + two deeper sweeps of 1,000 and 3,000;
  the MCP cohort and malware corpus are separate), the run's pre-release engine
  and commit-checkout reproduction are disclosed, and the annual malware figure
  cites Sonatype's primary report.
- **Shorter README.** Trimmed to a focused overview with depth relocated to
  `docs/` (including a new `docs/comparison.md`); integrations surfaced.
- **MCP Registry claim corrected** to match the live registry (see the 1.0.4
  note below).

## 1.0.4 (2026-07-20) — listed on the MCP Registry

**In plain terms:** pkgxray's built-in MCP server can now be found and
installed straight from the official Model Context Protocol registry, so any
AI coding assistant can add it in one step. No scanning behavior changed.

> **Note (2026-07-26):** The MCP Registry is still in preview and periodically
> resets its data. A live lookup of `io.github.adamsjack711-ux/pkgxray` may
> currently return no entry, in which case it needs re-submission — see
> [docs/mcp-registry.md](docs/mcp-registry.md). Local and `npx` setup does not
> depend on the Registry.

### What changed
- **Published to the [MCP Registry](https://registry.modelcontextprotocol.io)**
  as `io.github.adamsjack711-ux/pkgxray`, with a `server.json` describing how
  to launch it.
- **New `pkgxray mcp-server` command** runs pkgxray itself as an MCP server.
  Hosts that prefer zero-install can now start it with
  `npx -y pkgxray mcp-server` (the locally-installed `pkgxray-mcp` still works
  exactly as before). This is separate from `pkgxray mcp <target>`, which
  *audits* someone else's MCP server.
- No detection, dependency, or verdict changes.

## 1.0.3 (2026-07-18) — a shorter, sharper README

**In plain terms:** docs-only release. The package's code is identical to
1.0.2 — this exists so the npm page picks up the condensed README.

### What changed
- **The README is ~40% shorter** (458 → 277 lines) with nothing lost: the
  statistics essay became one sentence, six feature subsections merged into
  the "What it catches" table plus a short "Beyond detection" list, and
  everything cut is still one link away in `docs/`.
- **npm renders it correctly now.** GitHub-only `[!NOTE]` alert boxes — which
  show up as literal `[!NOTE]` text on npm — were rewritten as plain prose,
  and a dead in-page link to the comparison table was fixed.
- The project website's source now lives in the repo (`website/`), with
  social-share card images. This doesn't affect the npm package contents.
- No code, dependency, or behavior changes of any kind.

## 1.0.2 (2026-07-14) — the README shows itself working

**In plain terms:** docs-only release. The package's code is identical to
1.0.1 — this exists so the npm page picks up the new README, whose old
screenshots pointed at files that no longer exist in the repo.

### What changed
- **The hero is now a live recording.** An animated GIF of real `pkgxray
  guard` runs — `express` clearing, then a trojaned sample (modeled on the
  2024 `@solana/web3.js` compromise) blocked with cited evidence — replaces
  the static screenshots, plus a 60-second MP4 walkthrough.
- **Every capture shares one warm terminal theme,** including the re-captured
  MCP-proxy and hookshot stills (now unedited live sessions) and the browser
  extension popup.
- No code, dependency, or behavior changes of any kind.

## 1.0.1 (2026-07-12) — a safer "detonation" sandbox

**In plain terms:** pkgxray normally inspects a package *without* running it. The
optional `pkgxray canary` command is the one exception — you opt in, and it
actually *runs* a package's install scripts inside a locked room to watch what
they do. We seed that room with fake passwords ("decoys") and route all network
traffic into a recorder that never lets it out, so if the package tries to steal
a secret and phone home, we catch it red-handed.

This release makes that locked room genuinely locked. A review found several
ways a sneaky package could slip out or hide — this closes them. It only affects
the opt-in `canary` command; nothing else changes.

### What got safer
- **We now catch disguised secret theft.** Before, we only spotted a stolen fake
  password if the package sent it out as-is. If it scrambled it first (base64,
  hex, etc.), we missed it. Now we check for the common disguises too, so a
  one-line trick no longer beats the trap.
- **The room actually blocks the internet now (macOS).** Previously a package
  could open its own direct connection and sneak data out around our recorder.
  On macOS the sandbox now blocks all outside network access except the internal
  recorder — so that escape route is closed at the operating-system level.
- **Your real secrets are hidden (Linux).** The sandbox used to leave your
  *actual* `~/.aws`, `~/.ssh`, and `~/.npmrc` readable. Now they're hidden behind
  an empty folder, so a package only ever sees the fakes.
- **A runaway package can't wreck the machine.** The code being tested now runs
  with limits on CPU time, file size, and crash dumps, so it can't peg your
  processor or fill your disk while we watch it.

### What got fixed
- **A package can no longer freeze the scan.** One that held a network connection
  open forever used to make pkgxray hang. It now cleans up and moves on.
- **A clean result is now honestly labelled.** A quiet run used to say `safe`,
  which sounds like "this package is fine." But watching a package once can only
  ever *catch* bad behaviour — it can't *prove* good behaviour (clever malware
  stays quiet when it senses it's being watched). So a clean run now says
  **`not-observed`** ("we didn't see anything this time"), never `safe`. The
  normal (non-canary) scan is unchanged.
- **Odd folder names can't break the sandbox rules** (a path with a quote or
  backslash is now escaped safely).

_For developers:_ the `canary` command's JSON output is an
[Experimental surface](docs/json-schema.md); its `schemaVersion` moves `1 → 2`
because of the `safe` → `not-observed` rename. New fields: `netConfined`,
`resourceLimited`.

## 1.0.0 (2026-07-11) — 0 false blocks at scale; the stability contract is in force

The final item on the [path to 1.0](docs/compatibility.md#path-to-10) is
complete: the "0 false blocks" claim is now proven against real packages nobody
wrote as a test, not just a curated corpus. Every box on the checklist is
checked, so the [compatibility contract](docs/compatibility.md) now binds — a
breaking change to a **Stable** surface requires a major bump.

### Added
- **Top-1000 validation harness** (`scripts/validate-at-scale.js`,
  `validation/`). Runs `pkgxray guard` over the 1,000 most-depended-upon npm
  packages, classifies every verdict, and gates on **0 heuristic false blocks**
  (exit non-zero otherwise). Zero-dependency, reproducible against a committed
  corpus. Correct known-CVE blocks and audited *defensible* blocks (a package
  that genuinely performs the flagged operation — `pm2` installs boot
  persistence) are separated out; `error` (unpublished-since) is never a block.
  The first run surfaced **22 false blocks across ~7 detectors** — all now
  calibrated and each captured as a benign benchmark fixture.

### Fixed — calibration false blocks (top-1000, all now `review`/`safe`)
- **Dual-use URL shorteners no longer BLOCK.** A `goo.gl` / `bit.ly` in an
  error/doc link (bluebird, node-gyp, firebase, react-scripts, pm2, …) no longer
  escalates to a HIGH exfil block; only a hardcoded IP or a no-legitimate-use
  paste/webhook/OAST domain does. A lone shortener is review — matching the
  engine's own long-standing "not enough on its own to flag" comment.
- **Shell tab-completion installers no longer BLOCK.** `<tool> completion >>
  ~/.bashrc` (npm, and karma/pm2/yeoman which copied its model) is a documented
  user-invoked convenience, reviewed rather than blocked. Crontab / systemd /
  launch-agent / init.d / Windows Run-key writes still BLOCK.
- **Transform test-fixtures no longer BLOCK.** A `.txt`/`.md` fixture read + `vm`
  in a `test/` path (brfs, watchify, node-sass) is allowed the test-path
  downgrade; an *opaque* payload blob (`.dat`/`.bin`/`.enc`) still stays HIGH
  even in tests. A method call `b.require(x)` (browserify's bundler API) no
  longer matches the dynamic-require exfil shape.
- **Large legitimate bundles no longer BLOCK on obfuscation.** The decode→execute
  heuristic now requires the decoder and executor within ~600 chars (pouchdb's
  atob polyfill sits far from its view-compiler `new Function`), and the base64
  DECODE regex no longer matches the ENCODE form `.toString("base64")` (webpack's
  inline-sourcemap devtool).
- **Build artifacts no longer BLOCK as artifact-only-malware.** A generic
  `code-execution` / `dynamic-require` in a file that diverges from git source
  (Angular's fesm2022 bundles, Babel `.bc.js`, the requirejs r.js optimizer) no
  longer correlates to a tamper block — every transpiled artifact contains those.
  A genuine injected conduct payload (exfil / credential / persistence / …) still
  does.
- **Comments are no longer read as conduct.** An example IP (superagent's
  `// request.get('https://1.2.3.4/')`), an Apache license URL in `binding.gyp`
  (grpc), and a link to the `ExodusOSS` GitHub org (jsdom) no longer fire the
  exfil / native-build-fetch / crypto-wallet detectors. A `binding.gyp` action
  that merely `echo`es a build-help URL needs an actual fetch tool (curl/wget/…)
  to block. Doc-site bundles under `docs/`/`website/` get the non-runtime
  downgrade (datafire).
- **A 404 GitHub repo is now REVIEW, not BLOCK.** A deleted/renamed repo behind
  an abandoned-but-legitimate package (optimist → `substack/node-optimist`) is
  indistinguishable from a typosquat's fake link on the 404 alone, so it is
  flagged for review rather than blocked.

## 0.18.0 (2026-07-10) — EtherHiding detection, calibration benchmark, path to 1.0

### Added
- **EtherHiding / on-chain command-channel detection** (`onchain-c2-loader`). A
  blockchain-state read used to fetch a payload — `eth_getTransactionByHash`,
  TronGrid / Aptos account-transaction endpoints, EVM seed RPCs — co-located with
  a code executor (`eval` / `new Function` / `vm` / `child_process`) blocks as
  the EtherHiding shape: the chain is the command channel, so the committed
  loader never changes and there is no server to seize. A chain-read plus a raw
  calldata-extraction step (`tx.input.slice(2)` / Tron `raw_data.data`) without a
  visible executor is flagged for review. A plain chain-read that only reports
  status stays safe, so ordinary web3 libraries are not swept up.
- **Hidden self-`node -e` execution detection.** A `child_process` call that runs
  Node itself on an inline `-e`/`--eval` script is eval-by-subprocess; paired
  with an evasion option (`windowsHide` / `detached` / `stdio:'ignore'`) it blocks
  as a deliberately-silent, process-outliving stage-2 executor. The plain,
  unhidden form is review.
- **Calibration benchmark** (`benchmark/run.js`) — a 30-fixture advisory-modeled
  corpus (benign and malicious) with hard CI gates (0 false blocks, 0 full
  misses), making the calibration claim reproducible on every push.
- **Self-guarding release workflow** — publishing a GitHub Release runs tests,
  the calibration benchmark, and pkgxray's own supply-chain guard over the
  packed artifact before publishing to npm with provenance.
- **Path-to-1.0 freeze** — the JSON output schema (`docs/json-schema.md`) and
  the exit-code mapping are pinned by contract tests; CI runs a Node
  18/20/22/24 matrix; `mcp`, `mcp-proxy`, and the cache server graduated to
  Stable; canary sandbox hardened with a documented threat model.

### Fixed
- **MCP spawn PATH resolution** — bare stdio commands are resolved in the
  parent process (minimal system dirs first, then the operator's PATH with
  package-writable dirs stripped), so launchers outside the fixed system dirs
  no longer fail ENOENT. The child env stays fully scrubbed; an operator-PATH
  hit is surfaced as a diagnostic naming the exact binary.
- **Provenance-verified self-scan reports REVIEW, not BLOCK** — `pkgxray guard
  pkgxray` no longer blocks on its own signature database. The downgrade is
  verification-gated on npm↔GitHub parity against the canonical repo, so
  typosquats, forks, and tampered tarballs keep the full verdict; conduct
  findings (OSV vulnerabilities, install hooks) never downgrade.
- The MCP server reports the real package version (was hardcoded at 0.12.0).
- Exec-snippet null crash on encoded `child_process` payloads.
- node-ipc-style in-place file corruption (logic bomb) is now caught by the
  destructive-payload detector.

## 0.17.0 (2026-07-08) — security audit hardening + shared config

A full audit of the detection engine and every surrounding subsystem, the
resulting fixes, and a new shared configuration layer.

### Added
- **`.pkgxray.json` shared configuration** (`src/config.js`). One human-authored
  policy file read by the CLI, the MCP server, and the proxy through a single
  loader — no per-surface drift. Zero config is fully safe; the model is
  *tighten freely, loosen loudly*. Two invariants are enforced in code:
  allowlist entries must be pinned to `name@version` + `sha256`, and a published
  vulnerability can never be muted or allowed away. Muted findings stay visible
  in the report; every loosening is surfaced. See `docs/configuration.md`.
- Wired the config into all three surfaces: the CLI (`guard` / `audit` /
  single-file), the MCP server (tool-exposure filtering + stricter agent
  defaults), and the example proxy (shared policy governs the gate).
- Centralized fail-closed handling: a scan that errors/times out maps to
  `review`, never silently `safe`; CI exit codes honor a configurable `failOn`.

### Fixed — detection bypasses (verdicts that were falsely `safe`/`review`)
- **De-obfuscation no longer skips files over 100 KB** — split-string credential
  paths in large files are now folded and caught.
- **Static base64/`atob` decoding** of string-literal credential paths.
- **Runtime require-graph awareness** — a payload in `examples/…` reached from
  the package entrypoint is no longer downgraded as a "test fixture".
- **IP-encoding evasion** — decimal-dword, hex-dword, and IPv6 URL hosts are now
  detected (previously IPv4-dotted-quad only).
- **Column-wrapped base64** injection payloads in docs/comments are decoded.
- Modest non-English prompt-injection phrase coverage (review tier).
- The **browser extension is regenerated** from the current engine (the shipped
  copy had drifted far behind `src/auditor.js`).

### Fixed — coverage & extraction
- **Modern pnpm lockfiles (v9, the current default) now parse** — they were
  silently scanning to zero dependencies. v5/v6/v9 all handled.
- **Oversized files are scanned, not omitted** — files over the per-file cap are
  head+tail sliced instead of dropped, so a padded payload can't hide.
- **Tarball hardlink / newline entries are rejected**; extraction fails closed
  rather than letting a malformed entry abort (and thus skip) the scan.
- npm/yarn **aliases and url/workspace deps** are resolved or surfaced, not
  emitted to OSV as a false `safe`.

### Fixed — baseline & monitoring integrity
- A stored `.pkgxray.lock` `allow` can **no longer override a fresh OSV block**.
- `recheck` honors its **staleness gate** — an ancient/`checkedAt`-less baseline
  is no longer trusted as "unchanged".
- Version-drift no longer **fails open** when every update candidate errors.
- `.pkgxray.lock` writes are **atomic** (temp + rename).

### Fixed — MCP server adapter (the one place untrusted code runs)
- `PATH` is no longer inherited into the spawned server (untrusted-binary
  hijack); a minimal fixed `PATH` + an env denylist are used.
- Process-group kill hardened; the SIGKILL timer is no longer skippable on the
  timeout path. (The residual `setsid` grandchild escape is documented.)
- **HTTP transport SSRF guard** — loopback/private/link-local/metadata hosts are
  refused, with DNS-rebind pinning; opt out with `PKGXRAY_MCP_ALLOW_PRIVATE=1`.
- The rug-pull **pin fingerprint now covers `annotations`, `instructions`, and
  `capabilities`** (previously a post-approval flip of those went undetected).

### Fixed — network / cache / attestation
- `github.js` **re-validates redirect targets** and refuses `http://` downgrade
  (SSRF); JSON responses are size-capped.
- The self-hosted **cache server** no longer falls back to its own token for a
  tokenless client (confused-deputy); upstream JSON is size-capped; a disk cap
  was added.
- **Attestation strings no longer overclaim** — pkgxray parses SLSA provenance
  but does not cryptographically verify it; the code and rationale now say so
  plainly, a subject-digest binding helper was added, and the non-offsetting
  invariant (a forged attestation can never move a verdict toward safe) is
  retested. (Full sigstore/Fulcio/Rekor verification remains out of scope under
  the zero-dependency constraint.)

### Sandbox
- The opt-in canary sandbox kills the whole process group and keeps the egress
  capture proxy alive for a grace window, so a delayed beacon is still recorded.
