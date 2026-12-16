# Synthetic scanner-surface regression benchmark

This is the fixture stage of the npm-style testing workflow for the development
Python, Actions, skills/plugins, Rust/Go and VSIX tools. It is not a replacement
for real-world cohorts, independent labels, parser fuzzing or human review.

```sh
node benchmark/surfaces/run.js
node benchmark/surfaces/run.js --json
node benchmark/surfaces/run.js --surface actions --json
node --test test/surface-benchmark.test.js
```

The fixed manifest has 30 source/contract fixtures, six per surface, with declared
`benign`, `adversarial` and `unsupported` labels, a signal family, and expected
SAFE/REVIEW/BLOCK verdict. The first run matched all 30 expected verdicts: 14
BLOCK targets and 16 REVIEW cases. Those counts describe this synthetic fixture
set, not package-malware precision, recall or registry prevalence.

No package code, extension entrypoint, workflow or skill command executes.
There are no network requests, package installs, or live Jev calls. Temporary
snapshots are private and removed after every case and again at runner exit.
Source strings and raw error bodies are omitted from results. Case/corpus,
fixture-builder, runner and scanner build SHA-256 identities are recorded.

## Which paths are exercised

- **Python** uses `auditEvidence` over supplied `.py` and manifest text, like the
  npm fixture benchmark. It does not acquire a wheel or verify its RECORD. The
  separate public eight-wheel acquisition run and guard integration tests cover
  those paths. Fixtures include decoded/fetched execution syntax, a prompt
  instruction, quoted/client-code neighbors and an unsupported variable input.
- **Actions** writes a local workflow/action snapshot and calls
  `scanGithubActions`. Fixtures cover event interpolation, prompt instructions,
  local JavaScript, pinned read-only settings, a legitimate OIDC release setting,
  and a dynamic reference requiring review. Remote action contents are not fetched.
- **Skills/plugins** calls `scanAgentSkills` on local instruction/manifest/script
  snapshots. Fixtures cover instruction overrides, bundled JavaScript, a literal
  Node `.txt` target, ordinary instructions/scripts and external dispatch gaps.
- **Rust/Go** calls `scanRustGo`. OSV replies and the integrity-test download are
  mocked. BLOCK targets test advisory propagation, text instructions and checksum
  mismatch, **not Rust/Go native malware detection**. Benign inventory and build
  script cases retain the mandatory behavior hold. No Cargo/Go tool is invoked.
- **VSIX** builds inert local archive pairs and calls `scanVsixUpdate`. Fixtures
  cover JavaScript/text signals, benign metadata changes, added execution
  capability, removed baseline risk and opaque native bytes. Its workers run only
  trusted scanner code. Archive bytes are never installed or loaded as extensions.

These are development regression cases selected to exercise documented behavior,
not held-out or independently adjudicated examples. They do not score the Jev
classifier. The separate `benchmark/jev-surfaces.js` corpus measures selection
and optional synthetic live classification while preserving static authority.

## Outcomes and gates

The runner uses npm-style expected-versus-actual outcome names:

| Outcome | Declared fixture expectation versus actual | Gate |
| --- | --- | --- |
| CORRECT | Exact expected verdict | Pass |
| FALSE_BLOCK | Expected SAFE/REVIEW, got BLOCK | Fail |
| MISS | Expected BLOCK, got SAFE | Fail |
| UNDER_FLAG | Expected BLOCK, got REVIEW | Warning |
| OVER_FLAG | Expected SAFE, got REVIEW | Warning |
| ERROR | Scanner did not complete | Fail; retained in denominator |

`hardGatePassed` checks false blocks, full misses and errors. It also fails if
a current experimental surface unexpectedly returns SAFE, grants installation
authority, or loses its mandatory hold. These authority violations are reported
separately from expected-verdict outcomes.
`allExpectedVerdictsMatched` is stricter: an UNDER_FLAG can keep the hard gate
passing while still making this field false. There is no hidden allowlist or
fixture replacement on failure. The manifest contains no expected SAFE case at
present because these experimental tools retain mandatory behavioral REVIEW
holds; the shared classifier supports SAFE expectations for npm-style outcome parity,
but changing the current no-clearance surface contract requires a separate review.

`declaredBlockTargets` separately reports BLOCK, REVIEW hold, SAFE and error
outcomes. `coverageHolds` counts REVIEW outcomes with mandatory hold reasons;
these are not confirmed malware detections. The confusion matrix is an expected
verdict regression matrix, not a real-world accuracy estimate. Inert fixture
expectations also do not establish that every similar source pattern is malicious.

## Completing npm-equivalent evaluation

Keep this fixture result separate from the next stages: separately selected
adversarial/benign near-neighbors, held-out source cohorts, pinned real-artifact
compatibility runs, cross-platform archive checks, package/CLI/MCP smoke tests,
performance bounds, and independently adjudicated findings. Preserve failed and
excluded inputs; do not choose substitutes or tune labels based on scanner output.
The existing Python public run, Cargo smoke and historical external-source study
are distinct evidence with narrower scope, not extra labelled cases in this set.
