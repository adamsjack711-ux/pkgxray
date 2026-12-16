# VSIX script-text scope follow-up

The same three public Open VSX update pairs were scanned again after adding
bounded script-text checks. All three pair pins and six archive hashes matched
the [prior results](../coverage-followup-2026-11-29/vsix-results.json). All three
scans completed with REVIEW, zero errors/unprocessed entries and no high/critical
findings. Controls remain unlabelled; no accuracy, recall, false-positive or safety
rate is inferred. [summary.json](summary.json) binds both result hashes, the
manifest, source/build identities, commands and categorical totals.

| Observation across both sides of three pairs | Before | After |
| --- | ---: | ---: |
| Selected text files checked | 162 | 168 |
| Source omissions | 179 | 173 |
| Newly selected script text | 0 | 6 |
| Content compared by hash only | 172 | 172 |

The seven previously labelled unsupported-executable omissions were six UTF-8
demo scripts (Python, Ruby and PowerShell, one each in both Night Owl versions)
plus an executable-bit binary lockfile in the Dracula baseline. The latter
contains NUL bytes and remains opaque inventory only. It was never accepted as
source text. That distinction now has its own fixed omission category rather
than being described as an unsupported programming language. The six script
files reached the static source pass; unchanged archive bytes were not rewritten.

The new allowlist covers `.py`, `.rb`, `.ps1`, `.sh`, `.bash` and `.zsh`. They
receive neutral text/comment/Unicode checks and existing narrow Python source
signals in a separate non-npm pass inside the existing offline worker. This
avoids applying npm's JavaScript-shaped behavior heuristics to Ruby, PowerShell
or shell syntax. It does not interpret them or model their runtime behavior,
imports, shell expansion or invoked tools. An explicit unsupported-behavior hold
remains. Files admitted to this scope are the exact files available to subsequent
Jev sampling; no parallel source acquisition occurs.

The original per-archive limits remain: 100 selected files, 256 KiB per file and
2 MiB total. Existing JavaScript/manifest/document candidates consume that budget
first, so new script candidates cannot displace prior checks. Binary, oversized
and unsupported suffixes remain omitted with categories. The host adapter's
combined coverage flag stays false and no installation approval is granted.

**34 focused tests and lint passed.** Inert regressions cover comment injection,
narrow Python decoding signals, preserved JavaScript BLOCK priority, no
JavaScript-shaped findings on script examples, binary/source-budget omissions,
source redaction and Jev preview/mocked zero/one probability isolation. An initial
new test used a nonexistent category name for the Python signal; its assertion
was corrected to the existing `code-execution` category without changing the
scanner signal, source fixture or expected BLOCK outcome.

The actual cohort used clean source
`a77d6716475777a7305bff15e9ec3502f219e012`, runtime build
`4b1c6e8333aae1514d5a4908bd7104f29f7620560dc143b401025867661d0528`.
[scan-results.json](scan-results.json) is the source-free runner projection.
Archives and metadata remain in their existing private capture directory. No
extension, script, interpreter, build or target program was run; no new network
acquisition, Jev call or upload occurred. This is targeted verification of known
coverage gaps, not independent real-world malicious/benign evaluation.
