# Exact five-control capture and offline replay

The original five public Cargo controls were recaptured under a plan frozen
before network access. **All five archive SHA-256 values match the original
baseline pins**; no version or artifact was replaced. The old reports remain
intact. This is an exact-byte recapture, not recovery of the old deleted staging
directories or an independent set of five new controls.

| Stage | Selected | Scanned | Errors | REVIEW | BLOCK |
| --- | ---: | ---: | ---: | ---: | ---: |
| Strict original-pin capture | 5 | 5 | 0 | 5 | 0 |
| Externally pinned offline replay | 5 | 5 | 0 | 5 | 0 |

[comparison.json](comparison.json) binds the retained manifest and private
receipts. Both stages verified all five archive assertions and inspected the
same 116 source files / 942,355 bytes. Their projected results are identical.
Replay used the manifest SHA from the separately completed capture report and a
network-denying preload; **zero network attempts** were observed. Capture and
replay retained REVIEW and installationApproval=false throughout.

These are unlabelled controls, not independently certified benign. They contain
zero declared build-source references in the supported reader, so this real
cohort does not validate positive custom-reference collection. That behavior is
covered separately by inert local/artifact and packed CLI regressions. Neither
stage establishes native behavior, publisher trust, malware recall or a
false-positive rate. Provisional maturity scores remain unchanged.

The optional runner captures only the fixed five original archive pins and
bounded index response text. Private mode/owner, canonical path, stable
file-descriptor, link, byte and no-clobber checks protect retained inputs.
Finalization rereads all retained inputs before producing the manifest. Replay
requires an external manifest hash and verifies all five inputs before scanning;
invalid preflight retains five explicit not-run error rows. Fixed URL mapping
has no network fallback. Consistency checks do not claim an atomic filesystem
snapshot or an OS sandbox. See [the capture/replay guide](../../docs/cargo-public-replay.md).

On the committed revision in [summary.json](summary.json), **1,539 tests passed**
with zero failures and five existing optional/platform skips; lint passed.
Independent review caught and corrected an initial downloader-URL mismatch and
failure-report denominator loss before integration. Inert tests also exercise
real-scanner replay with HTTP, HTTPS and DNS forbidden, corruption, permissions,
link/race checks, external pins and source-free reference projections.

The scanner runtime, CLI, package metadata and README are unchanged from the
[seventeen-module, eleven-case packed checkpoint](../cargo-build-sources-2026-11-29/packed-smoke.json).
Its source/packed build ID matches this checkpoint. The earlier static benchmark
and adversarial gates therefore remain bound to the same runtime build; only
validation tooling and documentation changed afterward.

Raw retained archives, index bodies and receipts stay outside git with private
permissions. No target program, build script, compiler, installer or Jev review
ran. Source acquisition here concerned only these five fixed public controls;
the separate malicious-case metadata candidates remain unresolved and not run.
