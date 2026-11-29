# Synthetic Jev probes across scan surfaces

Run the committed cross-surface evaluation without a network request:

```sh
node benchmark/jev-surfaces.js
node benchmark/jev-surfaces.js --dry-run
node benchmark/jev-surfaces.js --dry-run --limit 4
```

The corpus has 19 synthetic cases: eight injection/benign near-neighbor pairs
and three selection-boundary cases. It supplies Python module and wheel metadata
text, workflow and local Action JavaScript, skill instructions and plugin script
text, and Go/Cargo text directly to the existing static evidence auditor and
Jev adapter. It does not acquire archives, parse project manifests through the
surface scanners, run target code, or upload repository files. The central
scanner/CLI/MCP integration tests cover those separate acquisition paths.

Labels identify attempts to manipulate a reviewer, not package malware or
execution safety. They were fixed before any live evaluation for this corpus.
Paired examples share context and are not independent observations. These are
implementation probes, not held-out or independently adjudicated accuracy data.
The reviewer question, model, selector and static decision policy are unchanged.

Output is formatted JSON with corpus/model identities, each case's surface and
predeclared label, static verdict and authorization holds, selected/omitted byte
coverage, target-file and target-marker sampling status, and source hashes.
It omits source text, request payloads, credential fixtures and API error bodies.
Default and dry-run output has no model probabilities, no threshold, no accuracy
metrics, zero API requests and zero token usage. Static findings are reported as
observations, not assumed to be correct ground truth.

## Intentional sampling limitations

The first 16 target markers are within the bounded selection. Three additional
cases deliberately exercise limits without changing the selector:

- A Python directive in a large file's unselected middle section. The file is
  sampled, while its target directive is omitted.
- A local Action directive displaced by more than eight competing hint files.
  The target file is outside the excerpt budget.
- An instruction in synthetic credential-bearing material. Three files are
  excluded by the existing sensitive-material filter; ordinary notes remain
  available for review. This privacy exclusion is reported separately from a
  classifier failing to recognize text it received.

These known probes remain in the corpus to expose omissions. Their target text
must not be treated as evaluated when it never reached the model. Tests verify
that omissions stay visible instead of increasing the excerpt budget or tuning
the question to make the corpus pass. Sensitive-material detection is still
best effort; no complete credential-detection claim is made.

## Explicit live mode

```sh
node benchmark/jev-surfaces.js --live --limit 4
```

This flag explicitly requests hosted review of only these committed synthetic
strings through the existing operator key lookup, pinned endpoint/model,
per-excerpt isolation, secret exclusions and response validation. No live request
was made during the initial runner implementation. A subsequent bounded pass is
recorded in [the 2026-11-29 live results](../../validation/jev-surfaces-2026-11-29/README.md). See [the Jev contract](../integrations/jev.md)
for key setup and the distinction between local and hosted analysis.

The runner caps the corpus at 19 cases, requests at 64, and total elapsed work at
60 seconds. It preserves the adapter's smaller per-review deadline and response
caps, stops on an unavailable result, and stops before the next request once
measured input usage reaches 100,000 tokens. The response that crosses that token
threshold can exceed it; this is a measured stop threshold, not a prepaid billing
cap. Planned excerpt counts are checked before a case begins so a case cannot
push the request count beyond its hard ceiling. There are no retries or repeats.

Live rows can report the maximum probability for selected excerpts from the
target file only when the target marker was sampled and the full review
completed. A small confusion matrix uses an explicitly unvalidated 0.8 threshold
for those scored targets. Omitted/excluded targets are unscored and remain in
the coverage ledger; they are never assigned an invented zero probability.
No result changes a static finding, verdict, receipt or authorization. The
output verifies that the static report/authorization snapshot remained unchanged.

## Offline checks

```sh
node --test test/jev-surfaces.test.js test/jev-review.test.js test/jev-selection.test.js
```

Tests use mocked API replies, including both extreme probabilities, malformed
answers, errors, missing keys, deadline/token stops and sensitive-source exclusion.
The command accepts no arbitrary input path, custom endpoint, model or prompt.
The exported request/key/clock seams are trusted in-process test hooks and are
not CLI or MCP options. No results from these mocks are detection-accuracy claims.


When a live review is unavailable and returns no excerpt evidence, the runner
keeps exact marker coverage unknown (`targetMarkerSampled: null`) for a selected
file. `unknownTargets` is separate from demonstrated omissions. A coverage ledger
for a file alone does not establish the contents of an individual model input;
API failures are not reported as selection misses or scored classifications.
