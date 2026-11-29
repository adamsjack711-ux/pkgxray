# Detection lane — credential flow v1

Baseline: **b536a89**. Contract frozen separately in **c63e572**, before implementation. Candidate runtime: **e42705f**. Exact contract bytes, source BUILD_ID and commit identity are in the raw result files. No publication, push, generated browser changes or paid Jev request occurred.

## Measured change

Provider API-key names, authorization values, passphrases and explicitly private signing/encryption-key names were not recognized as sensitive environment sources. With a complete package manifest, an outbound use could receive SAFE with no `credential-export` evidence. The AST and lexical fallback now share the same boundary-aware classifier. Public key metadata, key IDs, auth mode, local-only reads, overwritten aliases, shadowed process values and local functions named fetch remain unchanged in the frozen contrasts.

The change surfaces **REVIEW**, not proof of malware or an automatic BLOCK. The legitimate API-authentication fixture also receives REVIEW. This is a deliberate remaining review burden, not evidence of zero false positives or better malware precision. Computed require/getBuiltinModule calls now retain a flow-analysis coverage gap consistently with dynamic imports; existing unresolved-runtime holds remain.

| Frozen group | Baseline exact matches | Candidate exact matches | Skips |
| --- | --- | --- | --- |
| Sensitive flow | 1/12 | 12/12 | 0 |
| Safe contrasts | 10/10 | 10/10 | 0 |
| Legitimate authentication: REVIEW, never malware BLOCK | 0/1 | 1/1 | 0 |
| Coverage hold plus specific credential evidence | 0/2 | 2/2 | 0 |
| **All** | **11/25** | **25/25** | **0** |

Both baseline coverage cases already received a generic REVIEW; those did not satisfy the frozen specific-signal contract. There are **14 newly surfaced credential signals**, not 14 demonstrated malicious packages. The API variants are correlated; this is a small developer-authored inert regression set, not independent validation, a statistically representative corpus, or Socket parity.

## Existing checks and failures

- Unchanged 84-case calibration: **74/84 exact verdict matches** before and after; **36/36 malicious-labelled fixtures BLOCK**, **0/48 benign-labelled fixtures BLOCK**. Nine expected SAFE fixtures remain REVIEW (seven Python unsupported-behavior holds and two computed/evaluated-code cases); one expected REVIEW fixture is SAFE. These calibration drifts were not relabelled or silently counted as exact successes.
- Unchanged 180-case adversarial corpus: **0/90 malicious SAFE**, 33 BLOCK and 57 REVIEW; benign 78 SAFE, 12 REVIEW and zero BLOCK. Per-case severity ratchet passes before and after.
- Unchanged 20-case former holdout: **0/10 malicious SAFE**, ten REVIEW; benign ten SAFE, zero BLOCK. Per-case severity ratchet passes. This previously tuned corpus is not an independent holdout.
- Focused flow/sensitive-flow/contract tests: **35/35 pass**, **0 skips**. Source-only parser syntax checks: **6/6 pass**.
- Two in-memory control removals detected: **2/2**, **0 skips**. Removing new-key classification breaks 14 frozen cases; removing dynamic-module coverage reporting breaks one. Fixture source is never executed and checkout files are not mutated by this test.
- Baseline full suite: **1224 passed / 1229 total**, **0 failed**, **5 existing optional/platform skips**.
- Final candidate full suite: **1226 passed / 1232 total**, **1 failed**, **5 existing optional/platform skips**. The sole failure is Node/browser parity because the generated browser engine is intentionally still the original version. Root owns regeneration and integration lint; this lane is not claiming a clean full-suite release. The earlier candidate run (before the third boundedness test) is retained with 1225 passed, one parity failure and five skips.

The added terminal-name normalization examines only the last 128 characters. The pre-existing legacy regex remains linear and unchanged. A 100,000-character-key regression covers repeated calls without executing source; this is not a complete scanner denial-of-service proof. Names outside the catalog, dynamic property resolution, large realistic archives and uncertain behavior still require separate evidence/coverage handling.

## Reproduce

```sh
node benchmark/v2-detection/run.cjs
node benchmark/v2-detection/mutations.cjs
node --test test/v2-credential-flow.test.js test/flow-analysis.test.js test/sensitive-flows.test.js
node benchmark/run.js --json
node benchmark/adversarial/run.js --json --check-baseline
node benchmark/adversarial/run.js --holdout --json --check-baseline
npm test
```

`baseline-*.json` and `candidate-*.json` preserve every acceptance observation and existing benchmark summary. General-test logs retain all failures and skip names. The frozen contract digest is in `frozen-contract.sha256`; the test also pins it. Candidate source/rule changes require browser/website regeneration before release.

## 2.0 targets still unproved

Independent labels and a separately held corpus; real-world malware recall/precision; 10,000-version benign false-block rate; review burden on realistic SDK/authentication packages; independent citation/usefulness review; cross-platform performance and resource isolation; a matched Socket comparison. No target is marked achieved merely because these 25 fixtures pass. Existing code coverage gaps were not suppressed to reduce review counts.
