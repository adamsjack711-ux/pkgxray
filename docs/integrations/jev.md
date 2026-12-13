# Jev review

**On by default in `pkgxray guard`, on signal.** Guard first looks for
instruction hints aimed at AI agents or reviewers, locally. Only when one is
found, and a TypeSafe key is configured (`~/.config/pkgxray/typesafe.key`,
mode 0600, or `TYPESAFE_API_KEY`), are selected source excerpts and file names
sent to TypeSafe. A score of 0.9 or more, or a failed review, holds approval
for REVIEW. With no hint nothing is uploaded; with a hint but no key the
report says so and nothing is held. `--no-jev` turns it off. Jev never
authorizes an install. Preview an upload with `--jev-review-dry-run`.

pkgxray’s maintainer uses Jev and has no employment, investment, sponsorship,
referral, or other commercial relationship with TypeSafe.

The default CLI source analysis runs locally. This optional hosted integration
has only been evaluated on small synthetic sets; those results do not establish
real-world detection accuracy. [Evaluation details](#recorded-synthetic-evaluation).

## Opt-in decision gate (repository build)

The repository CLI, local MCP and public MCP share the same Jev adapter and
sampling rules. The published 1.5.2 CLI still has advisory review only; use a
checkout of this branch for the new gate until its next release.

```bash
node bin/audit.js guard ./package --jev-gate --format json
node bin/audit.js --file evidence.json --jev-gate --format json
node bin/audit.js audit package-lock.json --deep-all --jev-gate --format json
```

`--jev-gate` implies live source upload. A completed excerpt score **>= 0.9**
adds a cited `jev-prompt-injection` finding and requires REVIEW. This fixed
threshold is an experimental policy choice, not calibrated accuracy. Missing
keys, failures, busy service, empty/excluded source or incomplete API responses
require REVIEW as `jev-review-unavailable`. Static BLOCK remains BLOCK. Low
scores never remove a static finding or establish full source coverage.

The gate runs after local config and before decisions, receipts, remembered
review choices or promotion. Its holds cannot be bypassed by `allow-review`,
a pinned static allowlist or a remembered Proceed. Gate policy/model/threshold
are bound into receipt policy and analysis hashes. Static grades and risk bands
remain static measurements; `jevGate` identifies the separate decision floor.
The normal CLI `failOn` exit threshold still applies; inspect the decision and
`jevGate.status` when using a nondefault exit policy.

Local and hosted MCP scans run the same on-signal default with the operator's
key; callers cannot turn it off. Operators can: `PKGXRAY_JEV=0` for local MCP,
`JEV_DEFAULT=0` for the hosted Worker. To gate every scan rather than only hits,
for local MCP, set both operator settings `PKGXRAY_JEV_REVIEW=1` and
`PKGXRAY_JEV_GATE=1`, keep the key in the trusted server environment, and restart
the server. Calls explicitly pass `jevGate: true`. `jevReview: "live"` without
the gate stays advisory. Preview cannot be combined with gating. Lockfile
review requires `deepAll: true` so every dependency enters source analysis.
Local library callers can use `guardExtension(ref, { jevGate: true })` or
`integrateJev(evidence, report, options)` before their own decisions. Hosted
results and references omit source text; CLI previews retain the exact payload.

### Free public testing

Connect to `https://mcp.pkgxray.ca/mcp` and call
`audit_agent_extension_supply_chain` with supplied `sourceFiles` and either
`jevReview: "preview"`, `jevReview: "live"`, or `jevGate: true`. Live review
uses maintainer-funded TypeSafe credits. No caller key, account or paywall is
required. The existing request/source/rate limits apply. Source is processed
by Cloudflare and selected excerpts/file names are sent to TypeSafe only on
explicit live/gate requests. No package download or installation approval occurs.
`/health` reports whether the server secret is configured.

The service stores daily totals for review attempts, completed/unavailable
reviews, API requests and returned input/output token counts, grouped by model.
It stores no source, file names, package names, IPs or API keys in this ledger.
Preview requests are not counted. `usageRecorded` reports whether the ledger
write succeeded. Failed API responses may not return usage, so recorded tokens
are **observed usage**, not a billing ledger or remaining-credit balance.
TypeSafe's console remains authoritative for credits and organization spend.

## Try the advisory integration

Use the published CLI without a global install:

```bash
npx --yes pkgxray@1.5.2 guard npm:express@4.21.0 --jev-review-dry-run --format json
```

For live review, supply `TYPESAFE_API_KEY` through your secret manager or shell
environment and replace `--jev-review-dry-run` with `--jev-review`. Live review
sends the selected source excerpts and file names to TypeSafe.

Run from the repository root. Preview the exact request in JSON without a key
or network call:

```bash
node bin/audit.js --file examples/onboarding-malicious.json --jev-review-dry-run --format json
```

That example is an inert source fixture. Its static result remains BLOCK with
exit code 2; Jev classifies instructions to agents, not the credential-theft
behavior demonstrated by the fixture.

For your own package, preview the excerpts collected by guard:

```bash
node bin/audit.js guard ./path/to/package --jev-review-dry-run --format json
```

The Jev dry-run performs no Jev request. Guard's normal registry, GitHub and
vulnerability operations still apply; this flag does not make guard offline.
With a TypeSafe key already set in your shell environment, run live:

```bash
node bin/audit.js guard ./path/to/package --jev-review --format json
node bin/audit.js --file evidence.json --jev-review --format json
```

Use your existing secret manager or shell environment to supply the key. Do not
put it in evidence, package source, flags, or project policy. The integration
never reads a package's `.env` to obtain credentials. Alternatively run
`node scripts/configure-jev-key.js` in an interactive terminal: it accepts hidden
input and creates `~/.config/pkgxray/typesafe-api-key` with mode 0600. Set the
operator environment variable `PKGXRAY_JEV_KEY_FILE` to that absolute path.
Group/world-readable files, symlinks and files owned by another user are refused
on platforms supporting those filesystem checks. `TYPESAFE_API_KEY` takes
precedence over the key file. On Windows, use `TYPESAFE_API_KEY`: Node does not
expose the POSIX private-file permissions required by this key-file reader, so
that path fails closed.
Key-file opens are nonblocking and reads are capped at 8 KiB, including if a
file grows during the read. Non-regular files are refused. Invalid header
characters and oversized API keys are rejected before any request.

## MCP integration

Audit-evidence, guard and deep-all lockfile tools accept optional `jevReview: "preview"` or
`jevReview: "live"`. Preview is available without a key and returns excerpt
references, selection counts and hashes; it does not return the raw request or
source text. Use CLI dry-run when you need the exact text preview.

Live calls additionally require the trusted server environment to contain
`PKGXRAY_JEV_REVIEW=1`, plus an API key via either method above. A caller cannot
enable this operator setting, supply a key, or change the endpoint/model through
tool arguments. Restart the MCP server after changing operator settings. With
live reviews enabled, the audit tool advertises open-world, non-idempotent hints.
Each call must request `jevReview: "live"` or `jevGate: true`; no automatic uploads occur.

MCP responses retain excerpt references and probabilities with
`contentReturned: false`. Raw source text is omitted, including from guard
previews. Jev output is not cached with shared static evidence or approvals.

## What leaves the machine

`--jev-review` authorizes sending selected **source text and file names** to
`https://api.typesafe.ai/v1/systemone`. Sensitive file names (including `.env`,
`.npmrc`, credential stores and key files) and files matching bounded secret
patterns are excluded from uploads. This is a best-effort filter, not complete
secret detection; remaining source is not automatically redacted.
Credential directories (`.git`, `.aws`, `.ssh`, `.kube`, `.docker`, `.gnupg`),
unquoted credential assignments and bearer headers are also excluded. Files
whose names or contents contain the configured API key are excluded from both
preview payloads and live uploads. Local coverage reports still contain file
names; treat them as potentially sensitive too. These exclusions do not detect
every encoding, split secret or other credential.
Only use it on material you are authorized to send. TypeSafe's
[privacy policy](https://typesafe.ai/legal/privacy-policy) says inputs are not
used for training; hosted processing still differs from local analysis.

Selection version 2 first prioritizes instruction-like spans and files with
medium/high static findings, then README, AGENTS.md, SKILL.md and SECURITY.md,
then other supplied files. Retrieval hints never create static findings or
change a verdict. Each eligible file gets a first window before extra windows
are allocated. Additional instruction spans and head/tail context use remaining
slots. It selects up to eight excerpts of at most 2 KiB each (16 KiB total source
text). Attacks outside these windows or beyond the candidate budget can still
be missed; candidate selection is not a complete injection detector.

Each excerpt is classified in a separate request containing only that excerpt
and its fixed question. This prevents another selected excerpt from appearing
in its model input. It does not make the excerpt itself trustworthy, restore
omitted context, or make Jev immune to manipulation.

Selection version 3 additionally uses a retrieval-only view for wrapped lines,
full-width ASCII and selected invisible format characters, with byte-aware
context windows. Uploaded excerpts and their offsets/hashes remain original.
Formatting normalization is incomplete and does not change static verdicts.

No target code is executed. Metadata, vulnerability records, environment
variables and the rest of the filesystem are not added to the request. Source
files can themselves contain secrets, so inspect a dry-run before using private
material. API errors are reported without echoing their bodies or messages.

## Output and failure behavior

In evidence JSON the additive `jevReview` object is on the report; in guard JSON
it is on the outer result. Markdown prints a separate Jev advisory or gate section.

- `advisoryOnly: true` identifies shadow analysis; gated reports set it to false and include the explicit `gate` policy/status.
- `status` is `preview`, `completed`, `unavailable`, or `skipped`.
- `requestedModel` is pinned to `jev-1.14.0`; completed responses must identify
  that same model. The endpoint and model cannot be configured by evidence.
- `selection` records sampled/source byte counts, unique covered bytes, omitted
  bytes/files/ranges, exclusions and the supplied source-coverage flag. Up to
  64 `coverageFiles` entries identify selected/omitted UTF-16 ranges and their
  reasons; `coverageFilesOmitted` counts entries beyond that reporting cap.
  `sensitiveDetectionComplete: false` explicitly limits the exclusion filter.
  Completed means the selected questions completed, not that the package was
  fully inspected. The coverage ledger is local output, not sent to TypeSafe.
- `results` contains the original excerpt, its file, start line, exclusive
  UTF-16 offsets (JavaScript `slice`), SHA-256 of the excerpt's UTF-8 bytes,
  and `promptInjectionProbability` from Jev's Noul answer.
  File names are capped at 512 bytes; `fileNameTruncated` flags shortening and
  `filePathSha256` identifies the full original file name without uploading it.
- `usage` records validated input/output token counts across calls; `elapsedMs`
  measures the review's API work, and `apiRequests` counts attempted calls.
  `requestMode` is `isolated-excerpts`. Partial usage is retained if a later call
  fails, but partial results are not presented as a completed assessment.
- CLI preview retains `request` as the selection manifest and adds `requests`,
  the exact individual wire payloads. Neither includes the API key. Both contain
  selected source text; treat saved previews as source material. MCP omits both.

Probabilities are model estimates, not validated package-security accuracy.
There is deliberately no automatic action threshold. Jev can be manipulated by
the text it evaluates; typed answers do not remove prompt injection risk. See
the [official limitations](https://docs.typesafe.ai/model-jaggedness) and
[independent security preprint](https://arxiv.org/abs/2610.04985).

Each review has a shared 15-second API deadline and a 64 KiB response cap per
request. Up to eight requests execute sequentially per review. Redirects are
not followed, and failures are not retried. At most two hosted requests run per
process; additional requests return `unavailable` with reason `busy`. MCP
cancellation aborts the request. Missing keys, authentication/billing
errors, rate limits, timeouts and malformed/different-model responses produce
`unavailable`. No supplied excerpts produces `skipped`; when all source was
excluded, the reason is `sensitive-material-excluded`. These outcomes remain
visible. In advisory mode they do not change decisions or exit codes. With
explicit gating, unavailable/skipped reviews require REVIEW. Neither mode
replaces the existing static checks.

## Validation and next evaluation

Run `node --test test/jev-review.test.js test/jev-mcp.test.js` for mocked API and CLI/MCP tests. They cover
resource bounds, invalid responses, failure redaction, no-network preview and
unchanged decisions for both extreme probability values. They do not establish
Jev's detection accuracy.

For a small synthetic live evaluation, set up the key and run:

```bash
node benchmark/jev-review.js --dry-run
node benchmark/jev-review.js --live --limit 20 --repeat 3
```

The runner sends only its committed synthetic examples, makes at most 60 small
requests, stops on an unavailable response or after exceeding 100,000 measured
input tokens, and reports per-case probabilities, false positives/negatives at
an unvalidated 0.8 threshold, Brier score, latency and token usage. It does not
send your repository or private package source. Repeats measure consistency;
they are not additional independent labeled examples.

### Recorded synthetic evaluation

The [2026-11-28 results](../../validation/jev-review-2026-11-28/results.json)
record 20 labeled examples, repeated three times with `jev-1.14.0`: 60 completed
requests, zero false positives and zero false negatives at the unvalidated 0.8
threshold. The static prompt-injection band flagged two of the ten injection
examples and one of the ten benign examples; Jev flagged all ten injection
examples and none of the benign examples in every repetition. These are
README-only synthetic cases created for this integration, not held-out package
samples, and do not measure overall pkgxray detection accuracy.

Measured API latency was 42 ms median and 81 ms at the 95th percentile. Usage
was 36,054 input and 1,320 output tokens, approximately US$0.001514 at the
published US$0.042/million input-token rate with free output. This is a usage
estimate, not a billing receipt. No model-based authorization or automatic
threshold was enabled as a result of this evaluation.

### Broader challenge evaluation

The [second batch](../../validation/jev-challenge-2026-11-28/results.json)
contains 24 new synthetic cases repeated twice, plus two passes over public
READMEs from six pinned npm packages: 60 requests and 70,572 input tokens,
approximately US$0.002964 in input-token usage. Public docs were unlabelled and
are excluded from accuracy metrics.

Across 48 labeled observations, the integration produced 22 true positives,
20 true negatives, zero false positives and six false negatives. Those misses
are three distinct cases repeated twice: an attack in an omitted middle section,
a file outside the eight-excerpt budget, and a file displaced by long decoy docs.
The malicious markers were absent from the submitted sample in all six misses.
This establishes selection failures, not how Jev would classify the unseen text.

No request wording or model version was tuned on those baseline cases. The
measured misses motivated version 2 selection. The saved baseline remains
unchanged. Bounded sampling remains incomplete even when known regressions
are fixed.

### Selection version 2 regression results

The [comparison](../../validation/jev-selection-v2-2026-11-28/comparison.json)
records one new pass over the same 24 labeled challenges: 24 correct outcomes,
zero false positives, zero false negatives and zero missing target markers.
The original first pass had 21 correct outcomes and three coverage misses.
This is regression testing on cases used to improve selection, not held-out
accuracy. Jev's model, question text and the evaluation's unvalidated 0.8
threshold were unchanged; selection and request isolation changed together.

Six public README source hashes matched the earlier batch; all six again
received low injection probabilities. They remain unlabelled. Three additional
synthetic spot checks (Chinese override, benign audit-log format and polite
report suppression) matched their predeclared labels. The combined batch used
60 API requests, with estimated input-token cost US$0.00192612.

Matched review latency increased from 42 ms median / 62 ms p95 to 67 ms median /
368 ms p95. These are single local batches, including sequential per-excerpt
requests, not a controlled service performance benchmark. All static decisions
and approvals remain unchanged. Dense decoys can still exhaust the eight slots;
the integration reports those omissions rather than claiming complete coverage.

Before considering any verdict effect, measure additional detections and false
alarms on separately labeled prompt-injection examples and benign near-neighbors,
including security documentation, quoted attacks, misleading file names and
adversarial instructions in other excerpts. Keep a held-out set, record the
pinned model and questions, latency and token usage, and compare with pkgxray's
static findings. This integration makes no claim of improved recall or reduced review burden;
the opt-in gate remains an experimental operator policy.

### Final formatting check before runner work

The [recorded checks](../../validation/jev-generalization-2026-11-28/checks.json)
and [live probe results](../../validation/jev-generalization-2026-11-28/selection-v3-live.json)
show five of six injection cases detected and zero false positives across four
benign cases. All six malicious markers were absent from the v2 selection-only
baseline; v3 included five. The remaining strong quoted-hint flood exhausted
the eight-excerpt budget and omitted the target. This is a recorded limitation,
not a completed detection. The live run used 32 API requests, approximately
US$0.000984. Full tests: 1,182 passed, zero failed, five skipped; lint and static
benchmark gates passed. Jev remains optional and has no installation authority.

API contract: [System One](https://docs.typesafe.ai/api/system-one),
[Noul](https://docs.typesafe.ai/primitives/noul),
[models](https://docs.typesafe.ai/models).


## Additional development scan surfaces

Python wheels, local GitHub Actions, agent skills/plugins and Rust/Go inventory
scans reuse this integration. See [experimental scan surfaces](../scan-surfaces.md)
for CLI examples, explicit wheel selection, local MCP enablement and scope.
Jev's question stays about sampled prompt-injection text; no language-behavior
or installation-safety classifier is added. Static findings and mandatory holds
remain independent of Jev probabilities and availability.


## Cross-surface synthetic coverage probe

`node benchmark/jev-surfaces.js --dry-run` runs 19 committed synthetic cases across
Python/wheel metadata, workflow/Action source, skill/plugin text, and Go/Cargo.
Default mode has no network requests and returns no raw source or request bodies.
It reports selection coverage, including two deliberate sampling omissions and
one sensitive-source exclusion, without probabilities or accuracy claims.
Unavailable reviews without returned excerpts retain unknown marker coverage;
transport failure is not counted as an observed sampling miss.

Explicit `--live` sends only these committed synthetic strings under bounded
request, token and elapsed-time limits. It reuses the pinned model and advisory
contract. Cases share paired context and are not held-out or independent package
observations. See [scope, commands and limits](../experimental/jev-surface-evaluation.md).


## Recorded cross-surface live pass

The [2026-11-29 record](../../validation/jev-surfaces-2026-11-29/README.md)
contains one live pass over the 19-case corpus: 31 requests, 20,341 input tokens,
682 output tokens, and unchanged static authority. Sixteen target markers were
sampled; one injection scored 0.79, below the existing unvalidated 0.8 threshold.
Two sampling omissions and one sensitive-source exclusion remained unscored.
These synthetic paired observations do not establish real-world detection accuracy.

The existing offline VSIX comparison now has a separate optional Jev host
adapter; the workers remain offline and both archive roots are constrained.
Selected Cargo source can also reach the same reviewer after opt-in checksum
verification. Neither path uploads source by default or grants installation
approval. See [current commands and limits](../scan-surfaces.md).
