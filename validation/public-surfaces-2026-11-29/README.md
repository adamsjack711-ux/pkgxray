# Public Actions, Skills and Go captured cohort

Nine fixed public source captures completed acquisition, offline planning,
explicit pinning, a pinned plan and an actual offline scan. **Nine REVIEW, zero
BLOCK, zero SAFE, zero acquisition/scan errors and zero unprocessed entries.**
There were no high/critical findings. The selected inputs are unlabelled controls;
these are operational observations, not false-positive rates, malware recall or
proof that an upstream project is safe.

| Surface | Selected / scanned | REVIEW | Reported coverage complete / incomplete | Scanned files / reported skipped |
| --- | ---: | ---: | ---: | ---: |
| Actions | 3 / 3 | 3 | 0 / 3 | 29 / 7 |
| Skills | 3 / 3 | 3 | 1 / 2 | 43 / 83 |
| Go through Rust/Go | 3 / 3 | 3 | 3 / 0 | 129 / 0 |

Coverage flags apply to each scanner's declared scope. For Actions,
`sourceCoverage.complete` is deliberately false because runtime semantics remain
unmodeled, even if all selected files were collected. The Actions 0 / 3 flag
count is therefore not a collection-only failure rate. The
[follow-up diagnosis](../actions-coverage-followup-2026-11-29/README.md)
separates its seven omitted collection attempts from semantic holds. Original
JSON receipts and totals are unchanged. Coverage flags do not establish complete
behavior analysis. Actions retained local-source,
unpinned-reference, write/OIDC-permission and incomplete-source observations.
Skills retained unsupported-behavior holds; two captures had skipped source.
Go retained native-behavior and dependency-graph limitations despite complete
collection in its declared scope. The zero BLOCK count is not evidence of either
malware recall or independently adjudicated benignity. INFO missing-metadata
observations remain recorded in Skills and Go; nothing was tuned away.

## Selection before results

[selection.json](selection.json) was committed as
`115b236948c147ba62396d145264a66c019ab90a` **before acquisition or scanning**.
The GitHub connector confirmed each selected repository was public and resolved
the refs to the exact commits recorded there:

- Actions: `actions/checkout` v4.2.2, `actions/setup-node` v4.4.0 and
  `actions/cache` v4.2.3, each captured as its full repository source tree.
- Skills: `skills/pdf`, `skills/docx` and `skills/xlsx` from one pinned
  `anthropics/skills` main-branch commit. These three are correlated observations.
- Go: `go-chi/chi` v5.2.1, `gorilla/mux` v1.8.1 and `google/uuid` v1.6.0,
  selecting `go.mod` while capturing each whole containing repository tree.

The historical release refs are a fixed convenience selection, not the latest
versions or a current popularity ranking. No failed selection was substituted.
There are seven distinct repositories and seven downloaded archives for nine
selected captures. The archive and source-snapshot hashes, exact upstream URLs,
selection hash, acquisition/runner recipe hashes and private-record hashes are
in [summary.json](summary.json).

## Acquisition and scan boundaries

The connector supplies metadata/file reads but does not materialize complete
directory captures locally. After pinning, a private acquisition recipe fetched
exact-commit HTTPS `codeload.github.com` tarballs with concurrency two, a
32-MiB compressed bound, a 60-second download check and a 90-second per-repository
acquisition check. Paths were validated; links/special members were refused;
regular-file bytes were copied without calling `tarfile.extract`/`extractall`
or running target programs. Each selected capture was limited to 1,000 files,
32 MiB per file and 64 MiB total. These are application checks, not an OS sandbox.

The private capture totals were **681 files, 26,516,977 bytes**. Seven compressed
archives and all nine source trees were acquired successfully. Only the selected
skill subtrees were captured; their repository siblings were not included in
the skill source snapshots. Go captures include repository siblings because that
is the runner's declared manifest-scan behavior.

`validate-surface-cohort.js` scanned private temporary snapshots and
matched all nine expected source pins. Scanner source revision was
`115b236948c147ba62396d145264a66c019ab90a`; runtime build was
`1fe7febd1cdb4dc88694a9be9c7a6509e16f8924fdfc2fad30cd081c01acddfc`.
No detector, threshold or expected verdict was changed. All scanner work was
offline: OSV/vulnerability enrichment, artifact verification, Jev calls/uploads,
target execution, installation and build steps were disabled. Source content
was not returned in the cohort report.

```sh
node scripts/validate-surface-cohort.js --manifest <capture-root>/manifest-unpinned.json --timeout-ms 60000 --output <capture-root>/initial-plan.json
# The operator reviewed the fixed selection and source identities, then wrote
# observedSourceSha256 values as explicit sourceSha256 pins in a new manifest.
node scripts/validate-surface-cohort.js --manifest <capture-root>/manifest-pinned.json --timeout-ms 60000 --output <capture-root>/pinned-plan.json
node scripts/validate-surface-cohort.js --manifest <capture-root>/manifest-pinned.json --run --timeout-ms 60000 --total-ms 600000 --output <capture-root>/scan-results.json
```

Raw captures, archive bytes, recipe and categorical per-case receipts remain in
the private validation directory outside the repository. Public evidence
contains aggregate findings and public input identities/hashes, without source
payloads or a per-case verdict map. The acquisition recipe hash binds what ran;
its exact bytes and raw receipts are not redistributed here. Reconstruct inputs
from the pinned upstream archives and use the documented capture/hash recipe to
repeat the workflow; the public aggregate alone is not a runnable capture tree.

This adds real-source acquisition and scanner execution evidence. Independently
labelled malware/benign testing, broad ecosystem representativeness, remote
dependency resolution and live Jev performance remain separate work.
