# Runtime-surface expansion and retained validation history

This stage added optional large Actions entrypoint checks, public Go archive h1
verification, bounded VSIX script-text checks, and a narrow correction for linked
whole-environment exports in declared JavaScript runtimes. It also extended the
pinned cohort runner and synthetic Jev evaluation. These remain unpublished
development features with mandatory incomplete-behavior holds.

- [Large Actions scope](../actions-large-mode-2026-11-29/README.md): five original
  large bundles acquired and checked as text, 14,313,790 bytes across three
  captures. Skipped reference attempts fell seven → one. This is an explicitly
  broader opt-in scope with separate worker limits; the original default scan and
  its limits remain unchanged. Existing flow and runtime gaps remain, including
  the one-MiB flow-analysis boundary. All three controls remained REVIEW.
- [Go artifact controls](../go-artifact-2026-11-29/README.md): three real archive
  h1 values, three embedded go.mod h1 values and three supported module identities
  matched. 128 source files were collected; all three collections remained partial
  and all three decisions REVIEW. No sumdb signature or publisher authentication
  is claimed. That earlier run's distinct build identity remains recorded.
- [VSIX script-text scope](../vsix-script-text-followup-2026-11-29/README.md): six
  Python/Ruby/PowerShell entries across the before/after archives now receive text
  checks, without claiming interpreter semantics. The integrated quiet replay
  read 168 source entries, leaving 172 hash-only entries and one opaque binary.
- [Runtime/dist correction](../direct-env-transfer-2026-11-29/README.md): the exact
  original inline-export fixture is retained. A supported straight-line AST fact
  links whole-environment serialization to a fetch body in a declared runtime;
  that evidence survives the usual generated-output downgrade. Shadowed names,
  unrelated/selective data, dormant/dead/conditional code, unsupported options and
  ambiguous imports remain outside the proof. Normal host builtins are assumed;
  this is static linkage, not certification that a request executed or completed.
- [Expanded live Jev probes](../jev-expanded-2026-11-29/README.md): eight synthetic
  targets sampled in 20 requests, four declared injections and four benign
  neighbors matching at the unchanged unvalidated 0.8 threshold. Static verdicts
  and authorization stayed unchanged. No public or malicious source was uploaded.

The integrated public-source cohort completed all nine original snapshot pins
in the explicit large-Actions mode: nine REVIEW, zero scan errors. The framework
preserves mode/status/counts without source content or caller-selected limits.
This adds execution/compatibility evidence, not independent malware accuracy.

## Attempts, failures and correction

The integrated VSIX replay was **not first-attempt green**. While the full suite
was running concurrently, two pairs completed and the third hit the unchanged
15-second outer entry deadline. [Initial results](vsix-initial-results.json)
retain that error. A separate [quiet replay](vsix-quiet-replay.json) then completed
all three original pair pins with six matching archive hashes and unchanged
limits. No case was substituted, output overwritten or bound relaxed. Scheduling
sensitivity remains an operational limitation; do not report the first run as
three successful comparisons or combine the correlated attempts into accuracy.

The routing test's first fixture did not actually reference its root action;
correcting the carrier exposed the generated-path downgrade. Further isolation
showed it affected both inline and aliased exports under dist, rather than an
inline-versus-alias distinction. The original inline fixture remains in the
regression suite/replay; the routing control uses an established alias shape.

The first full suite after the behavior correction passed 1,469 tests, skipped
five and failed two older tests that explicitly required the old runtime/dist
downgrade. Those expectations were updated for the intended linked-export BLOCK,
with additional unrelated co-location, selective-env and unreferenced-dist REVIEW
neighbors. No detector or threshold changed to satisfy the expectation updates.
The next run passed 1,471 with five skips. After the explicit cohort-mode test was
added, **1,472 passed, five skipped, zero failed (1,477 total)**. Repository lint,
the 88-case calibration gate, 180-case synthetic challenge baseline and 20-case
former-holdout baseline passed. These development fixtures are not independent
holdouts. All 30 surface fixture verdicts matched: 14 BLOCK targets, 16 holds.

[Packed smoke](packed-result.json) passed eight CLI cases and the MCP
registration/redaction/Jev-preview/disabled-live checks. All fourteen expanded
runtime modules shipped, with matching source/packed build IDs. The package was
not published. The packed check preceded later test/framework-only commits;
the runtime build stayed
`1696134567c0dcb47c1e1f19de74f810c1669170c5b4ec2e1c78631334e55df8`.
[summary.json](summary.json) binds the distinct source revisions, log/receipt
hashes and retained attempts.

The [updated maturity assessment](../scanner-maturity-followup-2026-11-29/README.md)
is qualitative engineering judgment, not safety or detection accuracy. The
[historical malicious Actions controls](../external-actions-2026-11-29/README.md)
still show one REVIEW, zero BLOCK, and one unavailable original among two selected
cases. The older npm/PyPI historical sample also remains a detection gap. Neither
hold is a confirmed malicious detection, and these outcomes were not tuned away.

Scanned public packages and malicious source were never built, installed or run.
No real malicious source was sent to Jev. Broader language semantics, independent
adjudicated labels, exact advisory attribution and runtime dependency resolution
remain separate work. [OSV feasibility](../osv-actions-feasibility-2026-11-30/README.md)
records why no-match advisory responses cannot clear exact Actions references.
