# Controlled performance executor v1.1 — implementation review only

This is a local implementation checkpoint, not performance evidence. The live entrypoint refuses `UNKNOWN_IO_BOUND`, exits 3, and records zero attempted children, zero cohorts and null p95. It does not inspect or change Colima, Docker contexts, profiles, mounts, processes or credentials. Its only optional write is an exclusively created output report. No telemetry file, provider selection, force flag, grant refresh or source override is accepted.

The current read-only capability findings are retained under `validation/npm-performance-executor-v1/pressure-{capabilities,storage-capabilities}-v1`. Completion-only disk statistics cannot bound unfinished I/O. Missing privileged PID statistics are unknown, not zero. Neither `IOServiceBusy` nor completed service totals qualify this machine. The missing pending-aware aggregate bound is a real blocker. No 300-second eligibility window was collected.

`classifier.py` implements the previously frozen PM001–PM024 interval/window semantics. Own work pressure is distinct from observed external activity; high physical activity with uncertain attribution is unknown. `workload.py` implements the unchanged 100 cold + 100 warm + 100 AB/BA pair population, fixed commands, private-cache inventories and nearest-rank p95. Baseline primed-cache versus candidate fresh internal-cache asymmetry remains explicit. `executor.py` implements fixed authority checks, retaining a failed attempt and null unattempted tail, structural preflight requirements, and an exact-command monotonic child primitive. No retry or survivor population is accepted.

The child primitive requires a process-local live seal; JSON data and synthetic intervals cannot supply one. **No current provider issues that seal.** A separately reviewed live collector and native staging/orchestration integration are still required on a fully observable managed runner. The child primitive has not been exercised against this VM; it is source-controlled, unreachable from this live entrypoint, and does not itself independently verify mounted artifacts. The structural correctness prerequisite is explicitly not an independent archive/signature verifier. The existing 100-artifact correctness smoke remains separate. Same-user code modification is outside this trusted-workflow boundary.

All 24 PM cases and 24 PX cases are tested as synthetic mechanics or copied-data mutations. Additional controls check nonfinite/null samples, force/telemetry flags and denied live permit creation. The PX checks are **not new actual VM, CLI, signature, network or mounted-boundary trials**. Existing real 11-case smoke evidence proves its own historical correctness scope. Neither synthetic records nor a caller-provided `actual-qualified-worker` label can cause the statistics reducer to issue performance credit. These controls do not satisfy the three performance release gates.

`implementation-manifest-v1.json` binds every file in this folder and the exact unchanged predecessor workload/classifier/control and root-authority inputs. Its sidecar detects accidental changes; it is not a signing authority and cannot protect against an owner replacing both. Root review must pin its exact digest independently. Old measured CI paths are untouched. Grant validity is fixed to the original review window; no future workload is authorized after expiry by these files.

Reproduce without creating a VM or timing work:

```sh
python3 ci/npm-performance-controlled-v1.1/test-controls.py
python3 ci/npm-performance-controlled-v1.1/test-manifest.py
python3 ci/npm-performance-controlled-v1.1/run.py
# Expected final command: exit 3, UNKNOWN_IO_BOUND, actualAttempts 0.
```

Only Python control execution time is observed by the shell; it is not recorded as an install or preparation measurement. No paid or live AI is used.

The entire v1 folder and its original 61/61 +7/7/root captures are preserved. Before this correction, the additive 185-case audit returned169/185: container false/float zero and a negative window start could clear; fractional integer counters returned pressure/quiet reasons rather than invalid-schema reasons. v1.1 requires strict nonnegative integer container counts, strict integer state/counter quantities, actual booleans for mandatory capabilities/ownership, and nonnegative integer monotonic timestamps. CPU/load/rate fields remain finite nonnegative real numbers. These are synthetic counter mutations only, not185 hardware observations.
