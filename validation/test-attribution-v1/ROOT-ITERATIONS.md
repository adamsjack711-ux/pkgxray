# Local test attribution iterations

This is bounded internal evidence for known maintainer testing, not real-user
enumeration or a count of all testing. No live provider, private ledger or
credential was used. The original private dashboard worktree is unchanged.

The original dashboard component is retained from commit
`72e17f9dca585fe9f2d789d7d816b4f36e46807a` in `baseline-component/`.
The frozen classifier contract and supplement contain 26 cases; the separately
frozen collector contract adds 12 cases without changing the original outcomes.

| Population | Original baseline | Final candidate | Skips |
| --- | ---: | ---: | ---: |
| Supplied-metadata classifier | 13/26 | 78/78 (3 x 26) | 0 |
| Mocked actual collector flow | 6/12 | 36/36 (3 x 12) | 0 |
| Existing component supporting tests | Not included in this baseline comparison | 42/42 (3 x 14) | 0 |

The classifier baseline is `baseline-final-1/results.json`; the collector
baseline is `collector-original-baseline-v1/results.json`. Candidate cohorts
are `candidate-collector-qualified-{1,2,3}/phases.json`, with adjacent
`-classifier/results.json` and `-collector/results.json`. Each cohort retains
all 13 component files, exact command/output hashes, real execution timestamps,
typed exits and unchanged CLI BUILD_ID before and after every command.
Child environments contain only PATH, an empty HOME, TMPDIR and LANG.

The candidate component was frozen in `71ec07c8`. Its component fingerprint is
`c0a00ff7a99bd15676435df734d3c0200382cc6156e996fcb1c2830a184c0e6a`.
The CLI runtime remains `ac673fcc7dd0d4dea4ca82c21461e4a5b31b04b54068b6afc9c51f0002f712cb`.

Intermediate failures remain available. An old supporting positive fixture
contained backwards chronology and failed 1/14 checks; its end timestamp was
corrected while the frozen backwards-history rejection case stayed unchanged.
The first full-collector adapter diagnostic had an incorrect promisify mock;
it is explicitly invalid evidence. The corrected adapter measured the
intermediate component at 7/12, identifying five remaining gaps. Those gaps
were fixed through strict fetched-history counts, UTC-normalized verification
selection and nanosecond-preserving chronology. The original baseline remains
6/12 and is not replaced with that intermediate result.

Incomplete history remains labelled incomplete. Completeness refers only to
the fetched creation-date query, which can omit earlier-created runs. Failed,
unreviewed, rerun and cross-day runs remain unclassified. Manual responses are
bucketed by the attempt's UTC start day. Unknown activity is never called users.

Reproduce a complete candidate cohort from this worktree with a fresh label:

```sh
node ci/test-attribution-v1/qualify.mjs --label local-attribution-recheck-1
```

No gate registration or release approval is implied. Independent compiler and
copied-input control review remains required before counting this evidence.
