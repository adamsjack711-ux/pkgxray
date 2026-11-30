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

The cohorts described above retain the first fixed collector iteration. A final
UI correction replaced an inaccurate claim of 100 fetched runs with "first
page". That component is frozen at `74c89eb`, fingerprint
`2dc626ba6488599e31238b70effe18a862bd5503370deea374e719c4bf17f58e`.
The final identical 26+12+14 suites were repeated three times in
`candidate-final-attribution-{1,2,3}` with all 156 outcomes passing and zero
skips. The original 38 classification expectations stayed unchanged.

The independent compiler replay is byte-identical to the reviewed final record:
114/114 classifications plus 42/42 mandatory supporting outcomes, with 116
attached input/proof files. All 16 copied-input compiler controls pass. One
added parent-failure control initially failed and was fixed before qualification;
that failure is retained.

`71315e79` registers this bounded population, bringing the stable ac673 runtime
checkpoint to 12/34 gates in `validation/v2-engineering-reviewed-release-v4`.
No release approval follows. The isolated 04a5 citation runtime still requires
its own source-bound evidence refresh; these records are not relabelled.
