# Primary-labelled historical Actions source controls

Two historical compromised commits were fixed before acquisition or scanning.
The labels come from primary incident records identifying malicious code, not
from scanner results or generic vulnerability-only classifications:

- [Reviewdog maintainer advisory GHSA-qmg3-hpqr-gqvc](https://github.com/reviewdog/reviewdog/security/advisories/GHSA-qmg3-hpqr-gqvc).
- [Reviewed advisory GHSA-mrrh-fwg8-r2c3](https://github.com/advisories/GHSA-mrrh-fwg8-r2c3).

[summary.json](summary.json) records both immutable public source identities,
the frozen selection hash, runtime/source identities, aggregate outcomes and
private-record digests. No input was substituted because of an unavailable
original source or an observed scanner outcome.

| Pipeline stage | Count |
| --- | ---: |
| Selected historical controls | 2 |
| Exact original archive requests attempted | 2 |
| Acquired | 1 |
| Acquisition errors / unavailable original | 1 |
| Scanned | 1 |
| Scan errors | 0 |
| Not run because acquisition unavailable | 1 |
| SAFE / REVIEW / BLOCK among scanned | 0 / 1 / 0 |

**The REVIEW is a hold, not a confirmed malicious detection.** No malicious
BLOCK was observed. The unavailable case stays in the selected denominator of
two; the scan-only denominator is one. No accuracy, false-positive rate or
representative ecosystem recall is inferred from this small sample. Skills,
Go and VSIX malicious-labelled controls are not represented here.

The acquired original tree was copied as regular-file data beneath a separate
minimal local-invocation project. An inert workflow carrier explicitly referenced
that captured action; it was never run. The original source bytes were not
edited or manually inserted into scanner evidence. Critical source Git blob
identities matched independently fetched metadata. Original archive/tree hashes,
carrier byte hash and the final derived snapshot pin distinguish this context
from a pristine upstream workflow or a registry artifact. No remote transitive
payload was fetched. Collector/runtime limitations remain part of the result.

The cohort followed an offline plan, explicit source pin, pinned plan and actual
offline scan using the existing `validate-surface-cohort.js` path. The selected
capture pin matched. Source collection reported two files and its combined
coverage flag remained false. That flag includes semantic limitations and does
not by itself enumerate every uncollected behavior. No detector, expected
verdict, resource bound or checksum was changed to obtain this observation.
The large Node-entrypoint mode was not applicable to the acquired context.

Acquisition used only exact original codeload URLs over HTTPS with redirects
disabled, an 8-MiB compressed cap, 32-MiB expansion cap, 4-MiB member cap,
2,000-entry ceiling, 20-second socket timeout and a 60-second deadline checked
between download/archive reads. Links, special entries, unsafe/colliding paths
and inconsistent critical identities were rejected. Deadline checks and scanner
worker guards are not a general OS sandbox.

No target code, Actions runner, shell command from the source, Git hook,
installation or build ran. No source was uploaded to Jev and no vulnerability
enrichment was requested. Malicious source, per-case outcome mapping, detailed
collector-gap analysis, raw receipts and exact reproduction carriers remain in
the private validation directory (0700, files 0600). Public evidence contains
no payloads or bypass instructions, following [the security policy](../../SECURITY.md).

This records a real externally labelled detection gap without tuning on it.
Further collector work and separately labelled validation remain separate tasks;
this result must not be rewritten as a successful malware detection.
