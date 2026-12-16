# Actions and Cargo/Rust target maturity

The target is a defensible **10/10 under the existing engineering rubric** for
both Actions and Cargo/Rust. It is not a detection-accuracy percentage, a claim
that arbitrary packages are safe, or permission to reinterpret missing evidence
as success. The existing five equally weighted 0–2 components remain unchanged.
The [current maturity pointer](../../validation/current-maturity.json) identifies
the latest assessment. Historical scorecards remain unchanged snapshots; the
5/6 starting assessment is separate from the current 7/7 assessment.

| Component | Actions now | Cargo/Rust now | Required evidence for 2 |
| --- | ---: | ---: | --- |
| Supported-input identity/integrity | 2 | 2 | Verified expected bytes and exact selected identity through the actual supported acquisition/collection path, with mismatches, omitted data and origin assertions separate. No publisher-trust claim. |
| Behavior coverage | 2 | 2 | Substantial connected configuration/source analysis across a prospectively declared meaningful scope: triggers, bindings, value flow, mutation/control contexts and source/sink relationships. Explicit abstention outside that scope. |
| Empirical evidence | 1 | 1 | Substantially broader independently adjudicated original benign/malicious cases across independent families and relevant strata, frozen labels/candidate before untouched evaluation, with errors and coverage uncertainty retained. |
| Bounded engineering/integration | 2 | 2 | Preserve bounds, errors, privacy, cancellation, CLI/MCP and shipped-artifact parity as capabilities grow. Existing 2 is scoped engineering judgment, not an independent security audit. |
| Published/operational maturity | 0 | 0 | A reviewed published adapter with documented supported platforms, safe operator configuration, compatibility/update/rollback checks and operational evidence. Reference npm release history does not transfer. |
| Total | **7** | **7** | **10**, only after all components are supported. |

No component increases solely for more parser shapes, synthetic pass counts,
repeated compatibility controls, REVIEW holds, advisory matches or live toy Jev
labels. The rubric supplies no fixed sample-count or accuracy threshold; do not
invent one after seeing results. Any quantitative evaluation acceptance criteria
must be declared prospectively with the supported threat model and reviewed
before evaluation. Adequacy for empirical 2 requires independent review rather
than an automatic threshold chosen to fit available samples.

## Work sequence

1. Freeze supported threat-model strata and outstanding evidence. Keep collection,
   source behavior, advisory identity, native/opaque execution, dependency graph
   and installation authority distinct. Scope cannot be narrowed after a failed
   evaluation merely to award points.
2. Build an Actions integrity path for one explicitly selected immutable action.
   The eventual adapter needs an independently supplied archive SHA-256 plus a
   full commit/tree/content binding, bounded acquisition/extraction and exact
   source handoff. A pure Git object verifier is a first primitive, not a finished
   input-integrity path or a score increase. A local content hash alone cannot
   authenticate a repository, revision or publisher. Workspace-relative remote
   composite references must remain unresolved rather than silently interpreted
   as action-repository-relative paths.
3. Extend Rust beyond a single syntax template into a bounded typed value-flow
   reader. Start with immutable bindings and ownership for environment and file
   values reaching stdout. Literal replacement/redaction, wrong types, moves,
   unknown calls and unsupported syntax need meaningful negative neighbors.
   These conditional REVIEW facts alone do not earn behavior 2 or prove malicious
   intent. Actions needs similarly substantive connected behavior analysis;
   encoded staging metadata alone is insufficient.
4. Assemble newly attested original cases and separately adjudicated controls.
   Pre-register families/roles/labels/byte identities; preserve unavailable and
   unresolved candidates. Dependency carriers are not direct malicious-body
   examples, and unlabelled public controls are not certified benign. Separate
   development from genuinely untouched evaluation and never tune on its results
   while still claiming it is unseen. Report BLOCK, REVIEW, SAFE, errors, not-run
   and incomplete coverage separately with uncertainty; no silent substitutions.
5. Exercise the actual packed artifact and supported platform/operator matrix.
   Verify integrity failure paths and original-only Jev handling, full static
   report/authorization parity, bounded responses and rejected live requests
   unless the operator explicitly enables them. Jev stays advisory; static
   findings and installation holds remain authoritative.
6. Prepare a concrete release candidate and review its code, provenance, docs,
   compatibility and evidence. Publication is a separate final action after that
   review. A packed test or version bump is not published/operational maturity.
   Without publication, even all other components at 2 total at most **8/10**.

## Starting evidence and ongoing limits

The starting integrated source is `5b2bd3f9f99b6923e9fb9c5984cf7f3b081ef108`,
runtime `fd080d463f1d54aeda1384831ecb42200448fd9b644ced1b11f6eb62c4d8301a`.
It passed 1,603 tests with zero failures and five skips, existing regression gates,
and packaged checks for 19 modules, 15 CLI cases, three MCP/Jev fixtures and two
Cargo library cases. Those results are engineering regressions, not real-world
accuracy. The [quoted-variable checkpoint](../../validation/shell-quoted-variable-2026-11-30/README.md)
retains the exact pins and limits.

The [original-source baseline](../../validation/labelled-source-baseline-2026-11-30/README.md)
has five Actions selections: two scanned REVIEW outcomes, zero BLOCKs and three
not run. All seven Cargo selections lack verified original source bytes and
remain not run. Those observations belong to their original frozen detector;
they do not close gaps under a newer build. Current same-version replacement
bytes cannot stand in for an incident original. Replaying the same unlabelled
controls does not create independent evidence.

Changes must keep real/private sample mappings outside Git and out of Jev.
Use inert regressions and public aggregates under [the security policy](../../SECURITY.md).
No stage, Rust compiler, dependency build script or audited program is executed
by ordinary source scans. Unsupported native/full-graph behavior remains visible.
