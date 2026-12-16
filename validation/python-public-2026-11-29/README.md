# Fixed public Python wheel validation — 2026-11-29

Eight predetermined, exact-version public PyPI controls were scanned as data.
All eight registry SHA-256 checks and internal wheel RECORD checks completed.
There were no acquisition/scan errors, no high/critical findings, and no case
substitutions. Every result remained REVIEW because Python behavior is not fully
modeled. This is a small acquisition/integrity/coverage check, not a package
safety certification or an independently labelled detection benchmark.

The controls are established-package selections that are **assumed/unlabelled**.
No false-positive rate, recall, prevalence estimate or detection-accuracy metric
is calculated. They were selected before scanning, not because of a verdict.
The absence of high findings is an observation under the stated checks.

| Exact reference | Source files read | Wheel members inventoried | RECORD hashes verified | Verdict |
| --- | ---: | ---: | ---: | --- |
| `six@1.17.0` | 5 | 6 | 5 | REVIEW |
| `packaging@24.2` | 19 | 23 | 22 | REVIEW |
| `attrs@24.3.0` | 32 | 35 | 34 | REVIEW |
| `certifi@2024.12.14` | 7 | 10 | 9 | REVIEW |
| `charset-normalizer@3.4.1` | 17 | 19 | 18 | REVIEW |
| `idna@3.10` | 12 | 13 | 12 | REVIEW |
| `tomli@2.2.1` | 7 | 9 | 8 | REVIEW |
| `typing-extensions@4.12.2` | 4 | 5 | 4 | REVIEW |
| **Total** | **103** | **120** | **112** | **8 REVIEW** |

RECORD does not hash itself, explaining the eight-member difference between
inventory and verified member counts. The scanner's eligible source collection
was complete for all eight wheels; that does not establish complete semantic
coverage. In particular, `idna/uts46data.py` exceeded the narrow Python inspector's
50,000-token limit. The resulting mandatory `unsupported-behavior` finding is
retained as an explicit analysis limitation. No detector or threshold was tuned
on these controls to remove it.

The usual per-artifact unsupported-Python hold occurred in every case. Each also
reported informational missing GitHub metadata and missing `package.json`
diagnostics; the former was deliberately not requested, while a wheel is not an
npm package. These are observations of the current evidence contract, not
additional malware labels.

## Exact record and boundaries

[results.json](results.json) contains the cohort and runner hashes, artifact
filenames and SHA-256 values, registry integrity values, RECORD summaries,
scanner build identity, collection counts, categorical findings, source file
names and explicit disabled checks. It contains no source maps, source excerpts,
model requests, package payloads, raw errors or quarantine paths. Arbitrary
referenced text inside collector limitations is represented by a category/hash.

The recorded run used Node `v26.8.2` on Darwin ARM64, from clean source revision
`9b2570263bc15cd580f440ed009e83879b7dea08`. Its runtime scanner build ID was
`7fa3c9faa29bc833e27899fc177ac62b33251169f4733843a6237e80983d0016`.
The runner source is bound by SHA-256
`ae379e3c75c96a7a7d0f4cc5f264310b065e7abd27e67b1f1f4f02830a75658d`.
Timestamps and all per-case artifact identities are in the JSON record. That
revision contains the validation runner and the scanner from integration
revision `049650c`; later scanner revisions require a fresh identified run.

The run selected one universal wheel per pin with the existing guard's selection
policy. It did not inspect every platform variant, sdists, transitive dependency
source, or native execution. Registry digests and package-authored RECORD hashes
bind/validate bytes; they do not authenticate a publisher or certify behavior.

Vulnerability, GitHub metadata, GitHub diff, provenance, and direct-dependency
checks were disabled/not requested to isolate acquisition and source inspection.
No package was installed, imported or executed. No canary, Python interpreter,
build command, Jev request or other source upload was used. Staging was reaped by
the existing guard; its public artifact cache can retain verified wheel bytes.

## Reproduce

From the repository root, the default only describes the fixed cohort:

```sh
node scripts/validate-python-public.js
```

Explicit network mode uses the existing host-pinned PyPI acquisition path and
writes only sanitized validation metadata to a new file:

```sh
node scripts/validate-python-public.js --run-network --output /tmp/python-public-new-results.json
```

The runner never replaces a failed case and refuses to overwrite an existing
output file. It sends no source to Jev even if Jev credentials are configured.
Tests use fake guard results/transports and do not acquire packages:

```sh
node --test test/python-public-validation.test.js
```
