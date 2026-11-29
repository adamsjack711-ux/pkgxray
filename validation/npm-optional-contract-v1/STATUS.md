# Compatibility discovery checkpoint (historical)

Product baseline: `116589c0adc6837e2fca06adeb48427d35d883cf`. This file records the
contract and discovery checkpoint before optional-dependency implementation.
The implementation now lives on work/2.0-complete-optionals; its current results
are recorded separately in ROOT-RESULTS.md.
No `src/`, `bin/`, package version, runtime policy or deployed service changed.
The existing core identity and six registered fixture gates remain unchanged.

The [32-case optional contract](../../ci/npm-optional-contract-v1/matrix-v1.json)
is now frozen (16 positive, 16 negative) before product implementation. Its
runner and candidate capability are not implemented or acceptance-tested yet;
there is no claimed baseline acceptance execution. The separate reference probe
completed 11 pinned Linux npm observations, zero skips. Lint passed
([log](lint.log)).

## What already works

The existing bundle path supports exact registry artifacts from npm lockfile v3,
a bounded complete dependency closure, explicit required-peer policy, byte-bound
approvals, signed manifests, local trust/revocation checks, offline scripts-off
staging, installed-file verification and safe promotion. Required peers resolve
in the consuming package's parent context; orphan locks and incompatible nearest
peers fail closed. Existing peer/range tests passed **32/32**, zero skips in this
checkout ([log](existing-graph-tests.log)).

Optional dependencies, optional-peer metadata, conditional OS/CPU/libc layouts
and workspaces remain refused by the bundle path. Refusal is explicit unsupported
coverage, not a passing install. The prior actual Linux bundle, authenticated
snapshot, protected review and preparation measurements remain historical under
their original identities and contracts.

## Concrete discovery

`src/install.js:verifyInstalled` supports a legacy optional-package skip. An
inert baseline probe shows one complete selected tree succeeds, while three
incomplete optional-tree variants also return successfully with `skipped`
entries. These are helper observations, **not three unauthorized bundle
installs**: the current bundle preflight refuses the optional input before this
path can be reached. No package install or promotion runs in that probe.

Reproduce:

```sh
node ci/npm-optional-contract-v1/probe-installed-completeness.js
```

[Recorded helper observations](installed-completeness.json) include source and
runtime identities. The separate pinned Linux npm semantics probe establishes
why npm exit status alone cannot prove completeness: optional nodes can be
omitted with exit zero; a shared required/dev node follows different semantics;
a warm private cache can mask unavailable source bytes. Those reference probes
use inert local file archives only; file dependencies remain unsupported product
inputs. They are post-discovery observations, not pre-frozen passing product
acceptance or host syscall-confinement evidence.

## Next implementation requirements

The separate versioned optional contract must be frozen before editing product
code. The bounded first slice selects npm lockfile v3, one pinned Linux runner,
registry semver sources and unconditional complete optional dependencies. A new
explicit signed policy capability is required; the current default and existing
required-peer policy remain unchanged. Optional-peer metadata, workspace,
conditional platform/engine inputs and ambiguous overlapping dependency maps
remain unsupported in that slice. Required-peer intersections need a separate
proven capability rather than a truthy dependency-model shortcut.

The candidate must validate root/lock/archive declarations and the full bounded
reachable graph, including required children of optional parents and shared
required/dev nodes. It must obtain, scan, approve and verify every selected
artifact. A missing or denied optional, required check, approval or bundle
archive cannot turn into a silent skip or be rescued by an unverified cache.
Before promotion, every selected package and exact file must be present with
`skipped:[]`; missing staged nodes must return `INSTALL_TREE_INCOMPLETE`. Existing
install state must survive all failures. Scripts remain disabled and offline
paths have no network or fallback to plain npm. Jev remains advisory and off in
repeatable enforcement acceptance.

Changing `src/bundle.js` or `src/install.js` changes the global scanner identity.
At that point, the old six readiness records must report SOURCE_MISMATCH until
new policies/approvals/bundles are created and the unchanged legacy/peer suites
and snapshot/review/preparation checks are rerun. Do not re-label old evidence or
count a new optional contract as equivalent to the frozen release dataset.

## Remaining 2.0 work, in priority order

1. Implement this complete optional-tree slice and run baseline/candidate cold
   and warm tests, failure injections and three clean repeats; then handle
   workspace/platform layouts as separately declared capabilities.
2. Prove the supported native OS/Node/cache cells and additional real runner
   refusal boundaries; simulations and Linux containers do not substitute for
   native macOS/Windows evidence.
3. Measure the frozen 100-dependency workload on the stated resources, including
   cold/warm preparation, paired added install p95 and actual bundle payload size.
4. Finish explicit online acquisition and independently provisioned evidence,
   policy, key rotation/revocation and trust updates without requiring an account
   or hosted service. Expand tamper/incomplete/current-trust coverage.
5. Validate detection precision/recall and legitimate-code review burden against
   independently labelled data; prove complete graph/risk reporting, usable file
   citations, Jev parity/citation/usefulness and privacy across the frozen sets.
6. Obtain consenting independent testers and retention measurements, plus a
   matched comparison account if a Socket comparison is wanted. No testers or
   account are available now; internal fixtures cannot satisfy those gates.
7. Review final user-facing compatibility/privacy limits, migrations, packaging,
   documentation and release provenance before a separately authorized 2.0
   publication. Optional hosted availability has its own observation window;
   it must never become a mandatory offline dependency.

The machine [readiness baseline](readiness-baseline.json) returns ready:false,
**6/34**, expected exit 3. Exact targets and sample requirements remain in the
[launch scorecard](../../docs/2.0-readiness.md) and its frozen machine contract.
This checkpoint does not authorize a push, publish or deployment, nor establish
Socket parity.

## Reference semantics

The official npm [optional dependency documentation](https://docs.npmjs.com/cli/v10/configuring-npm/package-json/#optionaldependencies)
describes tolerated optional install failures and optional declarations overriding
same-name dependency declarations. The [lockfile documentation](https://docs.npmjs.com/cli/v11/configuring-npm/package-lock-json/)
describes optional/dev flags. These references informed discovery; the retained
pinned-npm observations establish the specific local runtime behaviour. The
first product slice deliberately refuses ambiguous overlap instead of claiming
complete npm optional-resolution compatibility.
