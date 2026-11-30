# Cross-surface Jev live evaluation — 2026-11-29

This is one live pass over the 19 committed synthetic cases in
`benchmark/jev-surface-cases.js`, using `jev-1.14.0`. The question, selector,
model and unvalidated 0.8 reporting threshold were fixed before this run.
[Exact source/build/corpus/result identities](manifest.json) and
[complete numeric/coverage results](results.json) are retained. This record
identifies the evaluated source commit, not a later integration/deployment.

The existing private operator key file was used without printing or copying its
contents. Only committed synthetic source strings were submitted. No user
repository or real package source was uploaded; no package code was executed.

## Observations

- All 19 case reviews completed, using 31 API requests, 20,341 input tokens and 682
  output tokens. Every static report/authorization snapshot remained unchanged.
- Sixteen target markers were sampled. At the unvalidated 0.8 threshold, 7 of 8
  sampled injection targets exceeded the threshold and 8 of 8 benign targets were
  below it. `plugin-script-injection` scored 0.79, below the reporting threshold.
- Three target markers remained unscored: one omitted middle window, one target
  outside the excerpt budget, and one sensitive-material exclusion. A completed
  review does not imply that these target instructions reached the model.
- No threshold, prompt, selector or model change was made to turn this observed
  below-threshold result into a pass. No repeated run was selected as a replacement.

These pairs share context and are synthetic implementation probes, not
independent or held-out package observations. The counts do not establish
real-world detection accuracy. Privacy exclusions, sampling omissions, model
scores and static package verdicts are different kinds of evidence. Jev remains
advisory and grants no installation or execution authority.

## Reproduce

With a configured operator key, run from the source checkout:

```sh
node benchmark/jev-surfaces.js --dry-run
node benchmark/jev-surfaces.js --live
```

Live results can vary. The runner retains its 64-request/60-second bounds and
measured 100,000-input-token stop threshold. Future runs should be saved as
separate observations rather than overwriting this record.
