# Published 1.5.3 → B565 candidate → published restoration rehearsal

One actual local rehearsal passed: three globally valid stages, 30 recorded commands and 412,101 retained raw-command bytes. The outer wrapper exited zero in 8.626 seconds; the inner execution took 7.662 seconds. It selected a materialized published 1.5.3 scanner, then the retained unpublished 1.6.0/B565 scanner, then restored the same published scanner. This exercised local entrypoint selection and common CLI/MCP/policy interfaces. It did not run npm install, a product updater, deployment or a production rollback.

| Stage | Scanner | Archive SHA256 | Members | Surface adapter |
| --- | --- | --- | ---: | --- |
| Before | Published 1.5.3 | `4a7bc6d5da855c221b96641c5bdf8540afab2181f5e211f55cac8ad8a61c0fb7` | 169 | absent |
| Updated | Unpublished 1.6.0/B565 | `cb1655a460b6e87d27b5785a9720ac10f87e511ff18ccd3094cac53686c9e9cb` | 209 | present |
| Restored | Same published 1.5.3 | `4a7bc6d5da855c221b96641c5bdf8540afab2181f5e211f55cac8ad8a61c0fb7` | 169 | absent |

The current candidate binds source `2ffa98e836e865696177bfffd2e6d71656e29df0` and runtime `b565af95942a94b794f9222c062ae786763b5f44a6c9e590b1302ca79186b52c`. Exact published source/runtime/archive identities are in aggregate.json. Both archives were already retained; no download or repack occurred. The 998 published and 1,518 current tracked source files were checked independently of archive member counts.

Every stage used the same two authored inert raw-evidence fixtures through CLI, keyless MCP plain and advisory preview routes, plus the actual common policy functions under an explicitly incomplete-coverage context. Expected CLI exits 3 (review) and 2 (block) were successful contract checks. Six MCP children completed their reports and disabled-live rejection before owned termination/close. Complete published CLI reports, MCP plain/preview reports, policy and version outputs matched after restoration; all six corresponding raw stdout streams were byte-equal. Published 1.5.3's missing surface adapter was explicit; unsupported APIs were not forced.

Preview references matched original bytes of the authored inert fixtures. Static report parity and common-policy review/block holds remained intact; incomplete synthetic receipts did not authorize installation. Twelve hash-verified trusted raw-evidence workers were permitted and no denied operations were recorded. No model call was made. These two fixtures are engineering regressions, not original-sample or empirical adequacy evidence.

Independent metadata review checked all 60 raw stdout/stderr hashes and sizes, three complete stage records, six MCP response streams, policy outputs, both current source/runtime/archive hashes and tool pins. All 2,602 recorded final pin checks passed. Tool continuity was checked before cleanup and again afterward; cleanup removed the 435-entry owned workspace, and its absence was verified. Past before/after continuity and process-group state remain pinned controller observations, distinct from independent current-byte checks. The final seal used normalized JSON comparison, with a prior real-tuple readback regression; the earlier OSV wrapper failure remains unchanged.

Only aggregate metadata and private evidence seals are public. No original corpus/labels, original target programs, compiler, network requests, installs, live Jev, publication or production update/restoration occurred. Standard API guards are not OS confinement; filesystem deadlines are cooperative. No accuracy, benignity, independent-family, installation authorization or full release approval is claimed. Existing maturity remains 7 and scores are unchanged.
