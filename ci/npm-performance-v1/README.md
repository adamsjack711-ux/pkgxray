# Proposed100-dependency performance workload

`workload-v1.json` defines all300timing samples and their expected successful outcomes before measuring:100cold full preparations,100warm full preparations, and100balanced paired offline installs. Thresholds stay30s/5s/2s at nearest-rank p95. It is an inert fixture characterization on one configured4vCPU/8GiB Linux arm64 VM, not a representative real project or native portability result. No timings or readiness registration yet.

The generator creates10direct parents and90transitive leaves,100distinct archives,500files,651548compressed archive bytes and1055990uncompressed file bytes. Exact archive/SRI/file maps and manifest/lock digests are retained in `validation/v2-engineering-evidence/performance-inputs-v1/inventory.json`. Generator and checker never execute package payload. The independent input checker and benign mutation controls passed5/5, with no skipped cases.

Real untimed source-bound Linux guard discovery found100/100 REVIEW decisions under unchanged built-in safe-only policy, not100ALLOW approvals. This setup result is retained. All100are legitimately review-eligible, with required source/vulnerability checks completed. A strict file/type/content/graph check inspected all500fixture files. A test-operator review grants file freezes the100actual existing review identities, unchanged across two full scans. Controls5/5 prove identity changes on exact archive bytes/policy and prevents inherited authority when required vulnerability evidence changes. This is internal fixture review, not independent human validation. No mandatory hold is waived or ALLOW receipt fabricated. A real no-grant prepare refusal and granted prepare/verify/install smoke are still pending, so these inputs remain ineligible for timing.

The workload's initial no-grant assumption is corrected explicitly by `performance-fixture-review-v1.json`: future positive measurements require those fixed, independently stored test-operator IDs, never per-run automatic grants. All preparation rescans and exact grant validation remain inside the timer. Human review effort is outside the proposed timing boundary. Thresholds, dependency graph, source bytes and supported checks are unchanged.

Plain npm's baseline uses a primed private cache. The protected candidate always constructs a fresh internal private cache from verified bundle bytes. This measures those actual configured workflows; it does not claim symmetric cache hits. Preparation warm-cache behavior must report actual refetch/rescan/cache hits separately. OS page cache is not cleared. Instrumented correctness proof stays separate from uninstrumented timers.

Reproduce fixture generation and control checks from the repository root:

```sh
python3 ci/npm-performance-v1/generate.py validation/PERF-INPUTS-NEW
python3 ci/npm-performance-v1/check-inputs.py validation/PERF-INPUTS-NEW
python3 ci/npm-performance-v1/test-inputs.py
```

The output must be new. The original pinned container probes used image `sha256:ee4f9e8732160bd59b9fc5742ab20360b145b5a1d4931c8c0f5cd733f7849bc6`, Node22.23.3/npm10.9.9, UID1000, read-only source, dropped capabilities and network-none. No paid AI requests or real credentials. An initial control-script invocation omitted the required source-root argument and failed before scanning; its empty output and setup diagnosis remain retained, separate from final5/5controls. No dedicated VM has been created; observed busy host load is not performance evidence.
