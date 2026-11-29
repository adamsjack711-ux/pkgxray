# Required-peer bundle compatibility: measured 2.0 lane progress

This branch adds explicitly opted-in required peers while retaining the existing
local-first, byte-bound approval and offline staging architecture. It is **not a
2.0 release** or proof of full Socket quality/platform parity.

## Implementation and frozen contracts

Baseline: `b536a89a376266936658a8a2888e74b66f4d0997`, runtime
`5aa3dafefdaa103cf3aa628ca732219cd58bc02f16979f93b9dbb7106e2e4ffe`.
Final product: `c929e30`, runtime
`9bc14bb7fbd0f18090017ea1d52e8f5232b24b92296f5f2b89cbd48ba0c78487`.
Runner: Linux arm64 Node **22.23.3**, local image
`sha256:ee4f9e8732160bd59b9fc5742ab20360b145b5a1d4931c8c0f5cd733f7849bc6`.
Host unit checks: Darwin arm64 Node26.8.2; this does not establish a native
protected macOS runner or any Windows installation support.

The original 84-case suite and its hashes remain unchanged. The new 29-case
[required-peer contract](../../ci/npm-bundle-compat-v1/matrix-v1.json) was frozen
at **5b3a6b3 before implementation**. Independent review later froze one separate
[orphan closure regression](../../ci/npm-bundle-compat-v1/regressions-v1.1.json)
at **125615d before fixing that gap**. All 114cases include explicit stage,
fixture/setup, mutation/cache, expected exit/reason and filesystem/network
outcomes. See [full matrix](FULL-MATRIX.md), [all observed data](full-matrix.json)
and [summary](summary.json).

An independently provisioned policy must explicitly set
`dependencyModel: "npm-required-peers-v1"`. The model contributes to signed policy
content identity and the signed bundle body. Legacy omission continues refusing
peers; changing/removing the capability invalidates old proof and unknown models
fail closed. No new CLI flags, account, proxy or hosted dependency are introduced.

Peers resolve at the consuming package's parent context. Private children cannot
satisfy peers; an incompatible nearest peer cannot fall through to an ancestor.
Root, transitive, scoped, nested and cyclic required peers are checked against
already locked exact allowed-registry artifacts. Tarball and lock peer maps must
agree. Root dependencies/devDependencies and required peers must reach every
locked artifact; orphan nodes fail before acquisition. Existing1000-package and
new 20000-edge bounds keep the graph traversal finite.

All archives retain exact-byte scanning, approval/review receipt binding,
independent trust/policy freshness/revocation checks, private offline npm staging
with `--ignore-scripts`, installed-byte verification and safe promotion. Jev is
off in the new suite and remains advisory in the unchanged parity cases.

## Measured results by iteration

| Suite | Original baseline | Peer iteration1 | Final closure iteration |
| --- | --- | --- | --- |
| Unchanged84 |84/84 |252/252 across3runs |84/84 |
| New required peers29 |5/29 |87/87 across3runs |29/29 |
| New orphan regression1 |0/1 (unsupported peer input) |0/1 when separately exercised: incorrectly PREPARE_APPROVED |1/1 |
| Final defined114-case contract |89/114 |Not present in initial113-case contract |114/114, one complete run |

Baseline supported positives were **40/53**; the remaining13 were unsupported,
not skipped or counted as passed. Final supported positives are **53/53**, with
**0/61 unauthorized negative installs/builds**, **114/114 expected reasons**,
**68/68 offline cases with zero network attempts**, **0/114 lifecycle markers**,
**0/114 skips**, and an independent **114/114** recheck. Earlier baseline peer
refusal was safe; gains are compatibility and precise diagnostics, not a claim
that baseline peers were unauthorized installs.

The earlier 339/339 repeat result belongs to the pre-closure product/113-case
contract and is retained as [iteration1](iteration-1-summary.json). After the
product changed, it is not used to claim three clean final runs. Root integration
must repeat the final114-case suite three times on the final combined scanner.

Independent rechecking reads retained signed archive bytes and compares every
installed file, process identity/capabilities, operator mount, signing-key absence,
actual JSONL audit records, exact artifact-decision multiplicities and network
syscall traces. Positive preparation/verification requires one decision per
artifact; install/build require two verifications plus one INSTALL_AUTHORIZED.
All negative peer cases authorize no artifact. [Peer recheck](closure-independent-recheck.json),
[unchanged suite recheck](closure-frozen-independent-recheck.json).

Focused final unit checks: **57/58 passed, zero failures, one existing
Windows-only refusal test skipped on Darwin**. Mandatory acceptance has zero
skips. The seven original peer-unit cases, orphan and edge-budget regressions
are included. The larger integrated repository suite is root's release check.

## Failures, control removal and root fixes

- Initial extension-harness attempt failed with a reporting-variable collision
  (`KeyError: network`). It changed no product state and is retained in
  `compat-baseline.log`; the harness was corrected without editing expectations.
- Original baseline 5/29 failures/unsupported outcomes are retained, including
  downstream cases whose peer preparation could not complete.
- Independent review found an orphan lock entry could be fetched/scanned and
  signed despite being outside the root's closure. No unauthorized-install
  bypass was demonstrated. The frozen v1.1 case and a red unit test reproduced
  this on d1deafc (exit0/PREPARE_APPROVED). Bounded reachability now refuses it
  with DEPENDENCY_SET_MISMATCH, zero registry requests and unchanged prior tree.
- Existing nearest-range unit assertions were preserved; the compatible root
  ancestor is now explicitly a root dev dependency so all three test packages
  remain required instead of using an orphan as a fixture.
- **4/4 benign control-removal variants were detected**: wrong peer context,
  removed range preflight, removed archive/lock peer-map binding, removed orphan
  closure check. Context/metadata/closure removals exported wrong approvals;
  the range removal was caught for fetching before a later metadata denial.
  Mutation runs deliberately exit1 and are excluded from release pass counts.

## Timing and bundle sizes, separately

[12 matched ordinary three-package installs per side](timing.json), preparation
excluded: baseline p95 **2079.28ms**, pre-closure peer candidate p95 **2072.79ms**,
paired-added p95 **+50.47ms**. The same pinned Linux image and fresh private npm
staging cache were used sequentially. The development host is shared and these
small fixture measurements are not a production prediction. Nearest-rank p95
with 12samples is the maximum. **Final closure-source timing is unmeasured**, and
the 2.0target100-dependency/100-pair workload has not been satisfied.

[Per-case current bundle bytes](bundle-sizes.json) are reported separately.
Fresh required-transitive/scoped exports are 8747bytes in the inert fixture;
ordinary export 6779bytes, nested 8803bytes, cyclic 8770bytes. Offline fixture setup
compacts manifest JSON, producing smaller raw file sizes for the same canonical
signed claims; do not compare the differently encoded stages as a size gain.

## Remaining 2.0 gaps

The full 12-cell OS/Node/cache matrix is **unmeasured**. This suite exercises one
Linux runner with selected cold/warm cases, not a complete per-cell matrix.
Native Windows remains explicitly unsupported; native macOS runner confinement
has not been established. Workspaces, optional peers and platform-conditional
or native build trees remain unsupported. Required peers with arbitrary real
projects need a separately scoped trial. Required vulnerability/trust snapshots
still need independent operator management; offline verification cannot learn
an unseen revocation. Human onboarding, large-workload performance, independent
malware/benign accuracy and direct Socket comparisons are not measured here.

## Exact reproduction

From this checkout with the existing local fixture image, use fresh labels:

```sh
node --test test/bundle-required-peers.test.js test/npm-bundle-ranges.test.js test/bundle-pilot.test.js test/install.test.js
PKGXRAY_BUNDLE_V2=all python3 ci/npm-bundle-v1/run-candidate.py replay-old
python3 ci/npm-bundle-compat-v1/run.py replay-peers
PKGXRAY_COMPAT_RECHECK_OUTPUT=validation/v2-bundle-portability/replay-peer-recheck.json python3 ci/npm-bundle-compat-v1/recheck.py replay-peers
PKGXRAY_RECHECK_OUTPUT=validation/v2-bundle-portability/replay-old-recheck.json python3 ci/npm-bundle-v1/recheck-results.py replay-old
# Repeat both acceptance commands with fresh labels three times on integration.
PKGXRAY_SOURCE_COMMIT=b536a89 python3 ci/npm-bundle-compat-v1/run.py replay-baseline
PKGXRAY_COMPAT_CASE=peer-refuse-orphan PKGXRAY_SOURCE_COMMIT=d1deafc python3 ci/npm-bundle-compat-v1/run.py replay-intermediate
PKGXRAY_COMPAT_MUTANT=closure python3 ci/npm-bundle-compat-v1/run.py replay-mutant
# Timing is a separate workload, never counted as acceptance:
PKGXRAY_COMPAT_TIMING=1 PKGXRAY_SOURCE_COMMIT=b536a89 python3 ci/npm-bundle-compat-v1/run.py replay-time-before
PKGXRAY_COMPAT_TIMING=1 python3 ci/npm-bundle-compat-v1/run.py replay-time-after
```

No pushes, publications, deployments, paid model calls, real credentials or
malware execution were used in this lane. Existing worktrees/edits were preserved.
