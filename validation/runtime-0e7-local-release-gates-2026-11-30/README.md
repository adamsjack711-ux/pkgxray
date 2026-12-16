# Local release compatibility checks for runtime 0e7

All seven selected command invocations exited successfully: calibration, adversarial regression, the former holdout regression, docs smoke tests, website generation, website validation and lint. Both wrapper attempts remain recorded as failures.

The first attempt stopped before any gate because the single-link file reader rejected the macOS system Git executable (78 links). The append-only second controller used a tool-only stable file-descriptor reader accepting an unchanged positive link count. Source and private evidence file rules stayed unchanged. This second attempt completed every command and confirmed their bounded captures, retained outputs and owned-process cleanup.

The second wrapper then failed its strict source identity comparison: website generation rewrote 11 tracked generated outputs. Every one of the 1,487 tracked files still matched the frozen byte manifest before and after; the 11 outputs had identical bytes but changed file identities/timestamps. The post-terminal comparison records that distinction without rewriting the failed terminal or rerunning commands. No unqualified wrapper pass is claimed.

The docs smoke suite passed 10 tests and explicitly skipped one optional published-README network check. Website validation covered eight HTML pages and four calibration runs; nothing was deployed. Regression corpora were already exposed, and the adversarial cases are synthetic. Their results provide compatibility evidence, not original-sample accuracy or new independent cases.

These commands used the frozen source checkout, not the retained package archive. The archive identity is included only to identify the same candidate runtime and does not turn these checks into packaged-product evidence. Network calls were guarded through JavaScript standard APIs, without an OS confinement claim. No originals, live Jev, target compiler or production publication were involved. Scores remain 7/10 each.
