# Registry cohort testing — 2026-11-29

These are aggregate operational observations from two real registry runs. The cohorts are **unlabelled reference controls**, not verified benign packages. Verdict distributions do not measure false-positive rate, malware recall, accuracy or package safety. No package names, individual results, source snippets or private malicious data are published here.

| Cohort | Rows | ALLOW | REVIEW | BLOCK | Errors | Collection complete / incomplete |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| npm reference | 100 | 11 | 87 | 2 | 0 | 49 / 51 |
| PyPI, wheel selected | 25 | 0 | 25 | 0 | 0 | 19 / 6 |

Every row has a distinct reference and an engine identity: pkgxray 1.5.1, build ID `1fe7febd1cdb4dc88694a9be9c7a6509e16f8924fdfc2fad30cd081c01acddfc`. All rows have null error fields. Exit codes agree with decisions: npm 11 × 0, 2 × 2 and 87 × 3; PyPI 25 × 3. No denominator excludes an error or failed row.

## Interpretation

Both npm BLOCK rows contain a high-severity `known-vulnerability` finding; neither contains a high/critical finding in another category. These are advisory/CVE observations, **not independently adjudicated vulnerabilities or confirmed malware**. Both also have incomplete-source-scan and supply-chain findings and INFO missing-evidence/missing-package-json observations; one has a stale-repository observation, the other an archived-repository observation. The JSON records category occurrence counts and rows containing each category separately, so overlapping evidence is not counted as separate blocked packages.

All 25 wheels remain REVIEW within the declared `python-manifests-text-and-limited-source-signals` scope and `single-wheel` artifact scope. Collection completeness does not remove that behavioral limitation or authorize installation. Five wheel rows report unsupported binary runtime coverage, two reach the 600-file limit, and one reports Python path/startup configuration requiring review; these groups overlap. No native-code malware recall is established.

The known PyPI metadata-model issue is visible in 24 of 25 wheels: an INFO `missing-package-json` finding. A wheel does not normally have npm's package.json; this is metadata noise, not a registry failure or malware finding. This evidence change does not alter or tune detectors.

## Acquisition, integrity and coverage

The npm rows report registry SHA-512 integrity strings for all 100 selections and artifact SHA-256 values for 98. The two BLOCK rows have no acquired artifact SHA-256; they must not be counted as completed artifact-integrity inspections. For the other 98 rows, the two recorded SHA-256 fields agree. No fresh acquisition or independent hash verification was performed to prepare this aggregate.

All 25 wheel rows report an artifact SHA-256, matching both recorded hash fields, and a registry SHA-256 integrity string. All 25 report verified wheel RECORD member hashes: 4,461 files in total, using SHA-256. RECORD signature verification was not performed and `publisherAuthenticated` is false in every wheel row. Member hash verification does not authenticate a publisher or prove safe behavior.

| Reported file totals | npm | PyPI wheels |
| --- | ---: | ---: |
| Inventory | 21,035 | 4,486 |
| Scanned | 10,188 | 2,567 |
| Skipped | 10,371 | 1,600 |
| Truncated | 0 | 0 |

These are sums of the reported fields, which are not asserted to partition inventory: metadata and other collection accounting can differ. npm's declared behavior scope is `npm-static-heuristics`. Complete means collection within the scanner's declared scope, not exhaustive execution analysis. npm has six rows with the 600-file-limit reason and one with a binary-runtime reason. Coverage gaps remain visible in verdicts and category totals.

## Selection and reproducibility

The npm input is the repository's **16 August 2019 most-depended-upon ranking**, taking its first 100 non-comment entries. It is not a current most-downloaded ranking. The PyPI input takes the first 25 entries of the repository's download-ranked list, whose metadata records a **1 August 2026** dataset update and **4 August 2026** fetch. Neither historical convenience selection is representative of today's ecosystem or independently labelled benign. These are current resolutions of historically selected names; rerunning may resolve different versions or advisory data.

Both runs used concurrency 2. The operator supplied these commands (only the private output directory is normalized below):

```sh
node scripts/validate-at-scale.js --limit 100 --concurrency 2 --timeout-ms 90000 --cohort npm-reference-testing --out-dir <private-output>/npm-100-2026-11-29
node scripts/validate-at-scale.js --ecosystem pypi --pypi-artifact wheel --limit 25 --concurrency 2 --timeout-ms 60000 --cohort pypi-wheel-testing --out-dir <private-output>/pypi-wheel-25-2026-11-29
```

Runner source was committed as `8e619ff`; the operator confirmed its bytes were unchanged since the cohort runs. This commit identifies the runner, while the engine build ID above identifies what the receipts reported. [summary.json](summary.json) binds the full runner commit, exact current runner bytes, full input-list bytes, input metadata bytes, selected ordered input hashes, and private raw JSONL hashes. It also records exact aggregate findings, integrity and coverage counts. Selection hashes use UTF-8 `JSON.stringify` of the selected name array without a trailing newline. Result names match the selected input multiset exactly; JSONL order is completion order because the runner is concurrent.

Raw receipts and resolved artifact identifiers remain private. Their hashes bind this evidence to those exact files, but the public aggregate cannot independently reproduce every receipt. No live Jev measurement was performed as part of preparing this evidence; it makes no new claim about Jev detection quality. The separate offline surface fixture benchmark and live Jev probe are different evidence, with different denominators.
