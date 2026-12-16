# Public VSIX archive comparison controls

Three real Open VSX before/after pairs were selected and pinned before scanning.
All three completed the actual offline snapshot/scanner path with matching source
pins: **three REVIEW, zero BLOCK, zero scan errors or unprocessed entries**.
This is a small archive/parser/comparison smoke, not extension-host compatibility
certification, a benign false-positive cohort, or malware accuracy evidence.

| Extension | Baseline → proposed version | Platform | Observed verdict |
| --- | --- | --- | --- |
| [dracula-theme.theme-dracula](https://open-vsx.org/api/dracula-theme/theme-dracula/2.25.1) | 2.25.0 → 2.25.1 | universal | REVIEW |
| [sdras.night-owl](https://open-vsx.org/api/sdras/night-owl/2.1.1) | 2.1.0 → 2.1.1 | universal | REVIEW |
| [zhuangtongfa.material-theme](https://open-vsx.org/api/zhuangtongfa/material-theme/3.20.7) | 3.20.6 → 3.20.7 | universal | REVIEW |

The selection was three manually chosen public theme extensions, followed by the
two newest stable numeric versions listed by each registry response at capture
time. The exact versions/platform were saved at `2026-11-29T23:46:58.786474Z`,
before archive acquisition and the scan beginning at `23:48:20.878Z`. No failed
input was replaced. Theme archives are a narrow convenience sample; the sample also
contains files that reached the JavaScript heuristics. No label beyond
`unlabelled` is asserted.

All six acquired archives matched the SHA-256 bytes served by their corresponding
registry checksum endpoints. Their compressed sizes total 4,517,344 bytes.
[summary.json](summary.json) records exact download/checksum/metadata URLs,
version/platform identities, individual archive sizes and hashes, metadata byte
hashes, source revision, scanner build ID and input/runner digests. Registry hash
consistency does not authenticate the publisher; signatures were not verified.

This was not a first-attempt successful acquisition. The initial downloader
allowlist lacked the actual `openvsx.eclipsecontent.org` CDN host and rejected
all six acquisition attempts while following checksum redirects. The official Open VSX
endpoint's HTTPS 302 host was inspected, that exact host was added, and the same
six pinned versions were retried. The six original acquisition errors, transport
correction and evidence hashes remain in the record. No scanner ran on that
failed acquisition attempt; no detector, threshold, expected verdict or scanner
resource bound changed to obtain the successful scan.

Acquisition used HTTPS only, a fixed host allowlist, at most two redirects,
8 MiB per archive, 1 MiB per metadata response, 4 KiB per checksum response,
20-second socket timeouts and a 35-second deadline checked between response
reads. The latter is not a hard whole-process wall-clock limit. Actual archives
ranged from 343,700 to 1,441,588 bytes. The separate scanner used the unchanged
15-second per-entry deadline and offline worker guards.

Every pair retains incomplete coverage and mandatory review. Across both sides
of the comparisons, the scanner reported 162 source files scanned, 179 omissions
and zero truncated files. These are the scanner's selected-source counts, not an
assertion that every archive member or every runtime behavior was analyzed.
Flow-analysis gaps and unsupported behavior remain visible; ordinary changed-file
findings are not adjudicated malware. No high/critical finding occurred in this
sample. REVIEW is a hold, not a confirmed malicious detection or installation
approval.

[scan-results.json](scan-results.json) is the runner's source-free projection.
[manifest.json](manifest.json) preserves the exact scanned relative paths and
pins. The selected archives and full metadata remain private; no extension was
installed, activated, built or executed, no Jev call/upload was made, and scanner
network/artifact verification were disabled. Registry acquisition was a separate
network step. Source payloads, source-bearing findings and archives are absent
from this public evidence directory.

The run used clean source revision
`bab37e0956289263393056610c6ee03710d9f52c`, scanner build
`1fe7febd1cdb4dc88694a9be9c7a6509e16f8924fdfc2fad30cd081c01acddfc`,
and Node `v26.8.2`. Evidence commits follow the measured revision.

The CLI sequence was an unpinned plan, a pinned plan and then an explicit scan:

```sh
node scripts/validate-surface-cohort.js --manifest <private-capture>/manifest-unpinned.json --output <private-capture>/initial-plan.json
node scripts/validate-surface-cohort.js --manifest <private-capture>/manifest.json --output <private-capture>/pinned-plan.json
node scripts/validate-surface-cohort.js --manifest <private-capture>/manifest.json --run --output <private-capture>/scan-results.json
```

The saved public manifest alone cannot scan this directory. Recreate the relative
capture layout using archives that match the recorded hashes before rerunning.
Keep new results separate; registry metadata may change and the cohort runner
refuses to overwrite existing output. This sample adds real archive coverage but
leaves publisher trust, larger extensions, native components, runtime behavior
and independently labelled malicious/benign validation unresolved.
