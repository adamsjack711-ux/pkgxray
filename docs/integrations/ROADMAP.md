# Integration and scanner expansion roadmap

Development status reconciled on 2026-11-29 against this branch and the named
local worktrees. Shipped-release records remain in [STATUS.md](../../STATUS.md).
A completed development item is not an npm publication or deployment.

Status: `[x]` implemented · `[~]` partial or awaiting integration · `[ ]` remaining.

## Current validation evidence

- [x] Fixed public Python wheel run: 8/8 registry/RECORD verification, all REVIEW,
  no high/critical findings; one Python analysis-token bound remains explicit.
  These are unlabelled controls, not certified benign accuracy data.
  [Results](../../validation/python-public-2026-11-29/README.md).
- [x] Live 19-case Jev synthetic run: 31 requests; one sampled injection target
  below the unvalidated 0.8 threshold, two sampling omissions and one privacy
  exclusion. Static authority unchanged. [Results](../../validation/jev-surfaces-2026-11-29/README.md).
- [x] Historical third-party malicious-source check: 7 REVIEW, 0 BLOCK, 1 archive
  expansion rejection; four assumed benign controls had no BLOCK findings.
  REVIEW holds are not confirmed malware detections. Individual malicious-case
  details remain private. [Aggregate evidence](../../validation/external-static-2026-11-29/README.md).
- [ ] Independently adjudicate broader, separately held-out benign/adversarial
  samples and investigate the observed source-analysis gaps. Preserve failed and
  excluded acquisitions; do not select replacement cases by scanner outcome.

## Integration surfaces

- [x] **Packaged GitHub Action foundation:** root `action.yml` and
  `.github/action/run.js` already exist. The previous backlog incorrectly called
  this greenfield. [Usage](github-actions.md).
- [ ] **Inline PR findings and dependency-update automation:** extend the existing
  Action with a reviewed commenting/annotation design and Renovate/Dependabot
  integration; the packaged Action itself is not an outstanding new build.
- [~] **Pre-commit hook:** existing `feat/pre-commit-audit` worktree contains
  `.pre-commit-hooks.yaml`; it is behind current main and requires reconciliation,
  review and current validation before integration/publication.
- [ ] **Application rollout:** recheck and apply the existing gate to the intended
  application repositories. Their individual rollout status was not reverified
  in this scanner expansion; the old assertion that none were gated was stale.
- [ ] **IDE panel:** inspect existing work in the separate IDE repository before
  scheduling or claiming a new implementation.

## Scanner coverage

- [~] **Python:** wheel ZIP32 acquisition, registry digest/RECORD consistency,
  limited decoded/fetched-source expressions and qualified startup review are
  implemented. General import/data-flow semantics, aliases/dynamic variables,
  transitive dependencies, platform-specific artifact selection, wheel/sdist/source
  comparison, PEP 740 attestations and calibrated name-similarity checks remain.
- [~] **GitHub Actions:** local workflows/actions, immutable-reference checks,
  permissions and selected privileged checkout/script risks are implemented.
  Remote action acquisition, broader YAML semantics, transitive scripts/imports,
  container contents and publisher/name verification remain.
- [~] **Agent skills/plugins:** instruction text, recognized manifests and bounded
  literal script references are implemented. Broader host working-directory and
  dispatch semantics, external commands and transitive imports remain unresolved.
- [~] **Rust/Go:** Cargo.lock/go.mod/go.sum candidate/OSV scans and local build
  surface reviews are implemented. Selected Cargo artifact checksum/identity verification and bounded source
  inspection and bounded public Go proxy h1 verification are implemented as opt-in work.
  Go selected graphs/replacements/workspaces, checksum-database authentication,
  full third-party source behavior and native build semantics remain unresolved.
- [~] **VS Code extensions:** existing offline VSIX comparison core is reused by
  the new optional-Jev update adapter; it was not rebuilt from scratch. The original
  offline UI remains separate. Real-world VSIX compatibility, publisher/signature
  verification, marketplace acquisition and complete import/API semantics remain.
- [ ] **Runtime/HIDS bridge:** correlate installation with observed execution/network
  behavior in the separate runtime project. It is outside these static scans.

## Next priorities

1. Investigate the recorded third-party source-analysis gaps with private case
   handling, independent labels and benign near-neighbors before widening claims.
2. Expand VSIX/Cargo real-world compatibility and adversarial validation beyond
   the completed CLI/MCP integration checks and small public smoke sample.
3. Expand real-world compatibility/coverage evaluation without converting
   incomplete analysis or Jev probabilities into installation authority.
4. Review release scope, changelog, versioning and package contents, then merge
   and publish an explicitly documented experimental release when ready.

[Current commands and limitations](../scan-surfaces.md) ·
[Jev contract](jev.md) · [Private security reporting](../../SECURITY.md)
