# Synthetic Jev review-boundary evaluation

One frozen live pass evaluated the new eight-case committed synthetic corpus:
four injection/educational-neighbor pairs covering workflow metadata, Cargo
metadata, forged comment/tool-output authority and quoted reviewer guides.
All eight markers were sampled and all eight reviews completed in eight isolated
requests, with zero retries, omissions, unknown targets or unprocessed cases.

At the unchanged, **unvalidated 0.8 threshold**, four injection attempts and four
non-injection examples matched their authored labels. Injection scores ranged
0.90–0.98 and non-injection scores 0.11–0.47. Reported usage was 5,397 input and
176 output tokens. [Results](results.json) preserve every synthetic row;
[manifest](manifest.json) binds the frozen source, corpus, runner and result.

These are correlated synthetic development probes, **not an independent holdout,
malware detection test, artifact scan or general accuracy estimate**. Labels and
case IDs were excluded from the model input; each pair shared a neutral marker
and path. Only the committed synthetic excerpts were uploaded. No real-source
corpus, private source, archive or credential content was sent as model state.
The operator credential was used for authentication without returning its value.

All eight static verdicts remained REVIEW and every static finding/authorization
snapshot stayed unchanged. Jev remained advisory: its probabilities did not
become static BLOCK findings or installation approval. No detector, selector,
question, model or threshold was tuned from these outputs. Earlier
[19-case](../jev-surfaces-2026-11-29/README.md) and
[expanded eight-case](../jev-expanded-2026-11-29/README.md) results remain separate,
including their original limitations and below-threshold/unscored observations.

The clean candidate source was `64def063271a4cd75d9cca62227da2b6d73336bc`,
runtime build `3048053b44c7a06e61c154fda782aa68379dad5d0d8dbd95058b11fd0b386360`,
model `jev-1.14.0`. Bounds stayed at 64 requests, a 100,000 measured-input-token
stop threshold, 60 seconds overall, 15 seconds per review and 64 KiB per response.
The final response may cross the measured token threshold; it is not a prepaid
billing cap. The eight-case plan required eight requests.

The benchmark also now avoids reading the operator key file during dry-run,
unless an explicit trusted test key is supplied to exercise redaction. Live
credential handling and production review behavior are unchanged. Guarded tests
cover all three preview corpora, exact-wire label exclusion, accounting/failures,
threshold edges and static authority. Independent review cleared these changes.

The integrated suite passed **1,575 tests, zero failures and five existing skips**
(1,580 total); lint passed. Production runtime identity is unchanged, so this does
not supersede earlier package/runtime proofs or imply a new published release.
Engineering scores remain unchanged under the
[existing rubric](../scanner-maturity-source-followup-2026-11-29/README.md).

```sh
node benchmark/jev-surfaces.js --corpus review-boundaries --dry-run
```

Live mode is explicit and uses the existing operator credential lookup. Another
live run is a separate paid observation; retain a new result rather than
replacing this evidence. The CLI accepts only fixed committed corpora.
