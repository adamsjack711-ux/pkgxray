# Same-input composite collection follow-up

The frozen historical Actions control from the
[original aggregate](../external-actions-2026-11-29/README.md) was checked again
after generic source-reference support. No detector, domain signature, expected
verdict, threshold or source budget changed, and no new payload was acquired.

The original selected denominator remains **two**: one acquired source context
and one unavailable original source retained as an acquisition error/not-run.
The actual scan denominator at each stage is one. All three source snapshot
pins match exactly. [summary.json](summary.json) binds original, intermediate and
final scanner revisions/builds and private receipts without source payloads or
per-case reproduction details.

| Stage | Files collected | Skipped count | SAFE / REVIEW / BLOCK | Scan errors |
| --- | ---: | ---: | --- | ---: |
| Original | 2 | 0 | 0 / 1 / 0 | 0 |
| First collector check | 2 | 2 | 0 / 1 / 0 | 0 |
| Literal-prefix follow-up | 4 | 0 | 0 / 1 / 0 | 0 |

The intermediate check exposed unresolved literal-command compatibility and is
retained intact. A narrowly supported shell-option prefix was then added with
generic positive/negative tests. Source collection improved; **the result still
remains REVIEW, with no malicious BLOCK or confirmed detection**. This targeted
known-gap retest is not independent malware accuracy evidence.

The collector now admits an unambiguous standalone root action manifest and
bounded action-directory-anchored scripts in supported composite Bash/sh steps.
Execution roles come from workflow discovery or explicit root/local-action
admission. Nested data and workflow files named like action manifests cannot
create Node runtime provenance. Unknown expressions, ambiguous mappings,
unsupported command/interpreter forms, links and budget failures remain explicit
gaps. Collected source remains subject to unsupported runtime/language semantics;
the combined coverage flag is false and installation stays unauthorized.

Seventy focused synthetic/entrypoint tests passed. They exercise generic roots,
literal references, metadata-role boundaries, resource/link guards and Jev
preview/mocked-response isolation. These regressions are implementation checks,
not externally adjudicated malicious labels or independent holdouts. See
[the supported grammar and limits](../../docs/actions-scan.md).

No workflow, shell command from the sample, target code, installer or build ran.
No source was uploaded to Jev. Raw malware/source, per-case outcome mapping,
carrier bytes and detailed collector diagnosis remain outside the repository in
the private validation directory. This aggregate follows
[the security policy](../../SECURITY.md). The original detection gap remains
visible rather than being replaced with a source-collection success claim.
