# Historical third-party source check — 2026-11-29

The existing `scripts/validate-external-corpus.js` runner was executed against its
fixed DataDog dataset revision and selection procedure. The selected cases were
fixed before any scan outcome. No target package code was executed, installed,
or uploaded to Jev. Temporary payloads were deleted by the runner.

[Source identities, bounds and aggregate counts](summary.json) identify this
observation. This is a source-only run with vulnerability/provenance/GitHub
network enrichment disabled. It evaluated source commit `049650c`, not the later
VSIX/Cargo integration work.

## Observations

| Control group | SAFE | REVIEW | BLOCK | Acquisition/extraction errors |
| --- | ---: | ---: | ---: | ---: |
| Dataset-labeled malicious | 0 | 7 | 0 | 1 |
| Project-selected benign controls | 3 | 1 | 0 | 0 |

One selected archive exceeded the ZIP expanded-byte limit. It was rejected and
not replaced. Seven remaining malicious-labeled cases were held at REVIEW,
including flow/coverage limitations. **No malicious-labeled case reached BLOCK.**
REVIEW is an unresolved hold, not a confirmed malware detection. Complete source
byte collection in some cases did not establish complete behavioral coverage.

This is a material limit of the current source analysis on this small historical
selection. The four benign controls are project assumptions, not independent
certification. Selection bias, derived package trees, disabled enrichment, and
the extraction rejection prevent broad accuracy or prevalence conclusions.

Individual malicious-package verdicts and source details are kept in a private
local results artifact rather than committed here. Its SHA-256 binds that
artifact. Aggregate counts can be discussed without publishing per-package
bypass guidance. Raw payloads are not retained.

Reproduce only in an environment suitable for static untrusted-archive analysis:

```sh
node scripts/validate-external-corpus.js
```

Keep individual case records private and report any suspected working bypass
through the repository's private security channels. No detector was tuned or
resource bound relaxed to make this run pass.
