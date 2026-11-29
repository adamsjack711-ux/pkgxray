# Offline dependency-update review — v2 work lane

This lane adds local `pkgxray changes` and explicit Action change-review inputs. It reuses existing installer lock validation, the pinned npm range parser and conservative fresh finding comparison. It performs no acquisition, install, lifecycle execution or package execution. **A comparison pass never authorizes installation.**

## Source and reproduction

Prior62-case tested implementation: `97ee36d772d0c9726e6d16a311b48aa6be8f61fd`.
Runtime BUILD_ID: `1ca55f38e4bf4fd645a455e157f7e19296887477c0f8ebe900cf48dbd00c6ad1`.
Environment: Darwin arm64, Node v26.8.2.

```sh
node benchmark/update-review-v1/run.js
node benchmark/update-review-v1/run-v1.1.js
node benchmark/update-review-v1/run-v1.2.js
node benchmark/update-review-v1/mutations.js
node --test test/dependency-changes.test.js test/github-action.test.js test/upgrade-diff.test.js test/recheck-version-drift.test.js
npm test
npm run lint
```

Repeat the three frozen runners with unchanged inputs/expectations three times. To replay original baseline, pass `/Users/jackadamslovell/Documents/pkgxray-2.0-update-baseline` (detached b536a89) to each runner. v1.1 before-fix baseline is `/Users/jackadamslovell/Documents/pkgxray-2.0-update-v11-baseline` (0dde248). Exact per-case expected/actual verdict, exit, reason, filesystem and blocked-network outcomes are retained in the JSON records.

## Same-suite results

| Group | Original b536 baseline passed / cases | Final passed / executions | Skips |
|---|---:|---:|---:|
| Dependency graph | 0 / 12 (unsupported) | 36 / 36 | 0 |
| Metadata and finding facts | 0 / 10 (unsupported) | 30 / 30 | 0 |
| Missing/contradictory evidence | 0 / 10 (unsupported) | 30 / 30 | 0 |
| Input/source restrictions | 0 / 11 (unsupported) | 33 / 33 | 0 |
| Explicit policy | 0 / 5 (unsupported) | 15 / 15 | 0 |
| Separate v1.1 independent-root-review regressions | 0 / 12 (unsupported) | 36 / 36 | 0 |
| Separate v1.2 prototype-policy regressions | 0 / 2 (unsupported) | 6 / 6 | 0 |
| **Total** | **0 / 62 (all unsupported)** | **186 / 186** | **0** |

Every final execution preserved input files and produced no staging/install filesystem mutation: **186/186**. Network traps recorded zero attempts: **186/186**. Every emitted comparison kept `installationApproved:false`. This is offline change-intelligence coverage improvement, not proof that the old baseline allowed unauthorized installs; the old command did not exist.

Final focused regressions: **37/37**, zero skips. Existing authored upgrade corpus: **10/10** on baseline and candidate. General suite: **1234/1239 passed**, **0 failed**, **5 existing skips**. Lint passed. The skips are four opt-in real-network/provenance checks plus a Windows-specific refusal test on macOS; they are listed in `final-full-tests.log` and excluded from mandatory acceptance. No live AI calls or real malware execution occurred.

## Measured failures and iterations

The original v1 contract was frozen before implementation (2e7f9aa); its48 verdict/exit expectations were never changed. Structural graph assertions were then strengthened so correct verdicts alone could not mask missed dependency or nearest-resolution changes. All48 still pass.

Independent root review found false passes for lifecycle hooks on newly added packages, contradictory required provenance, explicit license denial and malformed finding category output. A separate v1.1 contract was frozen before fixes. It improved **1/12 to12/12**, while original48 remained passing. Added packages now emit applicable introduced hook/provenance facts, required provenance observations must agree with verified checks, and explicit denied license strings block added/changed/unchanged packages. This is literal license-string policy, not SPDX-expression or legal analysis.

Own review then found an inherited `constructor` policy property could act as a configured action. A separately frozen v1.2 contract improved **1/2 to2/2** using own-property lookup, preserving explicit legitimate rules. Unknown syntactically valid category labels are retained as a digest instead of arbitrary output text. Root review additionally caught the same echo channel on informational not-observed labels; redaction now operates independently of policy action and preserves their SAFE/monitor semantics. Both privacy regressions are in focused tests. Initial failures and pre-fix repeat logs are retained and excluded from final release counts.

Deliberately removing graph range validation, exact evidence binding, required-evidence verdict holds, added-hook evaluation, provenance consistency, explicit license denial, category validation, own-property action lookup, Action incomplete-result enforcement and two independent output defenses was detected **11/11**. These use trusted harness-code mutations and harmless observations; no submitted source is evaluated.

## Trust boundary and remaining gates

**This is not authenticated PR enforcement.** Snapshots contain caller-supplied observation claims bound to declared name/version/integrity. This command does not authenticate receipts, inspect archive bytes, or prove a supplied provenance claim. Workflows must produce snapshots through trusted scan preparation and use protected maintainer policy. PR authors can fabricate snapshots or weaken a PR-authored policy. The Action fails incomplete comparisons regardless of warning threshold, but that is not a substitute for authenticated evidence production.

The proposed200 independently labelled PR fixtures are not met: these62 cases are deterministic maintainer-authored harmless regressions, including separate-agent code-review reproductions, not independent real-world adoption/detection labels. Workspaces, aliases, peers, optional/platform-specific inputs are explicitly refused in this lane. Broader support, actual protected PR snapshot production/receipt verification, SPDX expressions, independent usefulness evaluation and direct Socket comparison remain unmeasured or unsupported. **2.0 launch remains blocked by the broader scorecard.**

See `summary.json` for machine-readable counts and `docs/dependency-changes.md` for input, output, policy and Action contracts.

## Follow-up v1.3: platform input refusal

After the62-case proof above, root read-only triage confirmed platform-specific
inputs could be reported compared/SAFE despite the declared unsupported scope.
A separate v1.3 contract was frozen before fixing this gap. It improves **1/10
to10/10**: nine platform presence/type negatives and one ordinary unconstrained
positive. Project manifest and lock-root/package `os`, `cpu` and `libc` own
fields are refused consistently, including empty, null, malformed and undefined
API values. An exhaustive focused test checks126 API combinations (2sides ×
3positions ×3fields ×7values). The complete focused group passes38/38.

Fix implementation: `a758bdb04b8ac2fdc4e4f3e0444880880dac7016`; frozen contract
commit `d3d9fd8`. There are now **72 frozen CLI cases** (48+12+2+10).
Root integration must rerun the expanded suite and general checks on its final
combined runtime; earlier62-case and full-suite evidence above remains bound to
its recorded source and is not relabelled as expanded72-case proof.

The maintainer-order noise hypothesis did not reproduce: maintainers are already
normalized as a sorted deduplicated member set, and reordering the same names
with ownership-change:block produces SAFE/no new fact. No runtime change was
made for that hypothesis.
