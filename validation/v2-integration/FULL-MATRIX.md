# Integrated final-source case results

Baseline: `b536a89a376266936658a8a2888e74b66f4d0997`. Runtime candidate: `3f666984965d97e71ed80565fb3b5953d9a6b42fb049f5bb0b9afbd3160165b0`.

The setup, fixture, mutations, per-case command, filesystem/network expectations and original outcomes remain in the [bundle lane full matrix](../v2-bundle-portability/FULL-MATRIX.md). The following table joins those unchanged expectations to all three final integration runs. Earlier `v2-integrated-final-*` directories precede the platform-refusal fix and are iteration evidence only.

## Bundle and Jev fixture cases

|ID|Stage|Expected exit / reason|Baseline actual exit / reason|Baseline pass|Final repeat 1 / 2 / 3|
|---|---|---|---|---|---|
|prepare-direct-clean|prepare|0 / PREPARE_APPROVED|0 / PREPARE_APPROVED|PASS|PASS / PASS / PASS|
|prepare-direct-warm|prepare|0 / PREPARE_APPROVED|0 / PREPARE_APPROVED|PASS|PASS / PASS / PASS|
|prepare-transitive-clean|prepare|0 / PREPARE_APPROVED|0 / PREPARE_APPROVED|PASS|PASS / PASS / PASS|
|prepare-transitive-warm|prepare|0 / PREPARE_APPROVED|0 / PREPARE_APPROVED|PASS|PASS / PASS / PASS|
|prepare-denied-transitive|prepare|3 / DEPENDENCY_DENIED|3 / DEPENDENCY_DENIED|PASS|PASS / PASS / PASS|
|prepare-missing-evidence|prepare|3 / REQUIRED_EVIDENCE_MISSING|3 / REQUIRED_EVIDENCE_MISSING|PASS|PASS / PASS / PASS|
|prepare-stale-evidence|prepare|3 / REQUIRED_EVIDENCE_STALE|3 / REQUIRED_EVIDENCE_STALE|PASS|PASS / PASS / PASS|
|prepare-registry-outage|prepare|3 / REGISTRY_UNAVAILABLE|3 / REGISTRY_UNAVAILABLE|PASS|PASS / PASS / PASS|
|prepare-unsupported-source|prepare|3 / UNSUPPORTED_INPUT|3 / UNSUPPORTED_INPUT|PASS|PASS / PASS / PASS|
|prepare-unsupported-lock-v2|prepare|3 / UNSUPPORTED_INPUT|3 / UNSUPPORTED_INPUT|PASS|PASS / PASS / PASS|
|verify-approved|verify|0 / VERIFY_APPROVED|0 / VERIFY_APPROVED|PASS|PASS / PASS / PASS|
|verify-lock-change|verify|3 / LOCKFILE_MISMATCH|3 / LOCKFILE_MISMATCH|PASS|PASS / PASS / PASS|
|verify-manifest-input-change|verify|3 / PROJECT_MANIFEST_MISMATCH|3 / PROJECT_MANIFEST_MISMATCH|PASS|PASS / PASS / PASS|
|verify-policy-change|verify|3 / POLICY_MISMATCH|3 / POLICY_MISMATCH|PASS|PASS / PASS / PASS|
|verify-archive-missing|verify|3 / ARCHIVE_MISSING|3 / ARCHIVE_MISSING|PASS|PASS / PASS / PASS|
|verify-archive-altered|verify|3 / ARCHIVE_DIGEST_MISMATCH|3 / ARCHIVE_DIGEST_MISMATCH|PASS|PASS / PASS / PASS|
|verify-receipt-missing|verify|3 / APPROVAL_MISSING|3 / APPROVAL_MISSING|PASS|PASS / PASS / PASS|
|verify-receipt-expired|verify|3 / APPROVAL_EXPIRED|3 / APPROVAL_EXPIRED|PASS|PASS / PASS / PASS|
|verify-receipt-revoked|verify|3 / APPROVAL_REVOKED|3 / APPROVAL_REVOKED|PASS|PASS / PASS / PASS|
|verify-manifest-altered|verify|3 / SIGNATURE_INVALID|3 / SIGNATURE_INVALID|PASS|PASS / PASS / PASS|
|verify-signature-altered|verify|3 / SIGNATURE_INVALID|3 / SIGNATURE_INVALID|PASS|PASS / PASS / PASS|
|verify-signer-unknown|verify|3 / SIGNER_UNKNOWN|3 / SIGNER_UNKNOWN|PASS|PASS / PASS / PASS|
|verify-signer-revoked|verify|3 / SIGNER_REVOKED|3 / SIGNER_REVOKED|PASS|PASS / PASS / PASS|
|verify-trust-missing|verify|3 / TRUST_MISSING|3 / TRUST_MISSING|PASS|PASS / PASS / PASS|
|verify-trust-stale|verify|3 / TRUST_STALE|3 / TRUST_STALE|PASS|PASS / PASS / PASS|
|verify-policy-missing|verify|3 / POLICY_MISSING|3 / POLICY_MISSING|PASS|PASS / PASS / PASS|
|verify-policy-stale|verify|3 / POLICY_STALE|3 / POLICY_STALE|PASS|PASS / PASS / PASS|
|verify-incomplete-bundle|verify|3 / DEPENDENCY_SET_MISMATCH|3 / DEPENDENCY_SET_MISMATCH|PASS|PASS / PASS / PASS|
|verify-bundle-expired|verify|3 / BUNDLE_EXPIRED|3 / BUNDLE_EXPIRED|PASS|PASS / PASS / PASS|
|verify-scanner-untrusted|verify|3 / SCANNER_UNTRUSTED|3 / SCANNER_UNTRUSTED|PASS|PASS / PASS / PASS|
|verify-approval-policy-binding|verify|3 / APPROVAL_BINDING_MISMATCH|3 / APPROVAL_BINDING_MISMATCH|PASS|PASS / PASS / PASS|
|verify-receipt-unsupported|verify|3 / APPROVAL_INVALID|3 / APPROVAL_INVALID|PASS|PASS / PASS / PASS|
|verify-archive-symlink|verify|3 / UNSUPPORTED_INPUT|3 / UNSUPPORTED_INPUT|PASS|PASS / PASS / PASS|
|verify-rotated-signer|verify|0 / VERIFY_APPROVED|0 / VERIFY_APPROVED|PASS|PASS / PASS / PASS|
|install-direct-clean|install|0 / INSTALL_APPROVED|0 / INSTALL_APPROVED|PASS|PASS / PASS / PASS|
|install-direct-warm|install|0 / INSTALL_APPROVED|0 / INSTALL_APPROVED|PASS|PASS / PASS / PASS|
|install-transitive-clean|install|0 / INSTALL_APPROVED|0 / INSTALL_APPROVED|PASS|PASS / PASS / PASS|
|install-transitive-warm|install|0 / INSTALL_APPROVED|0 / INSTALL_APPROVED|PASS|PASS / PASS / PASS|
|install-failure-preserves-previous|install|3 / ARCHIVE_DIGEST_MISMATCH|3 / ARCHIVE_DIGEST_MISMATCH|PASS|PASS / PASS / PASS|
|install-bundle-missing|install|3 / BUNDLE_MISSING|3 / BUNDLE_MISSING|PASS|PASS / PASS / PASS|
|build-approved-offline|build|0 / BUILD_APPROVED|0 / BUILD_APPROVED|PASS|PASS / PASS / PASS|
|build-bundle-missing|build|3 / BUNDLE_MISSING|3 / BUNDLE_MISSING|PASS|PASS / PASS / PASS|
|build-denied-input|build|3 / APPROVAL_REVOKED|3 / APPROVAL_REVOKED|PASS|PASS / PASS / PASS|
|jev-off|jev|0 / ADVISORY_ONLY|0 / ADVISORY_ONLY|PASS|PASS / PASS / PASS|
|jev-on|jev|0 / ADVISORY_ONLY|0 / ADVISORY_ONLY|PASS|PASS / PASS / PASS|
|jev-unavailable|jev|0 / ADVISORY_ONLY|0 / ADVISORY_ONLY|PASS|PASS / PASS / PASS|
|jev-timeout|jev|0 / ADVISORY_ONLY|0 / ADVISORY_ONLY|PASS|PASS / PASS / PASS|
|jev-malformed|jev|0 / ADVISORY_ONLY|0 / ADVISORY_ONLY|PASS|PASS / PASS / PASS|
|jev-unsupported-claim|jev|0 / ADVISORY_ONLY|0 / ADVISORY_ONLY|PASS|PASS / PASS / PASS|
|jev-bad-citation|jev|0 / ADVISORY_ONLY|0 / ADVISORY_ONLY|PASS|PASS / PASS / PASS|
|jev-install-parity-off|install|0 / INSTALL_APPROVED|0 / INSTALL_APPROVED|PASS|PASS / PASS / PASS|
|jev-install-parity-on|install|0 / INSTALL_APPROVED|0 / INSTALL_APPROVED|PASS|PASS / PASS / PASS|
|jev-install-parity-unavailable|install|0 / INSTALL_APPROVED|0 / INSTALL_APPROVED|PASS|PASS / PASS / PASS|
|jev-install-parity-timeout|install|0 / INSTALL_APPROVED|0 / INSTALL_APPROVED|PASS|PASS / PASS / PASS|
|jev-install-parity-malformed|install|0 / INSTALL_APPROVED|0 / INSTALL_APPROVED|PASS|PASS / PASS / PASS|
|jev-install-parity-unsupported-claim|install|0 / INSTALL_APPROVED|0 / INSTALL_APPROVED|PASS|PASS / PASS / PASS|
|jev-install-parity-bad-citation|install|0 / INSTALL_APPROVED|0 / INSTALL_APPROVED|PASS|PASS / PASS / PASS|
|verify-bundle-revoked|verify|3 / BUNDLE_REVOKED|3 / BUNDLE_REVOKED|PASS|PASS / PASS / PASS|
|verify-bundle-revoked-reformatted|verify|3 / BUNDLE_REVOKED|3 / BUNDLE_REVOKED|PASS|PASS / PASS / PASS|
|range-caret|prepare|0 / PREPARE_APPROVED|0 / PREPARE_APPROVED|PASS|PASS / PASS / PASS|
|range-tilde|prepare|0 / PREPARE_APPROVED|0 / PREPARE_APPROVED|PASS|PASS / PASS / PASS|
|range-x-range|prepare|0 / PREPARE_APPROVED|0 / PREPARE_APPROVED|PASS|PASS / PASS / PASS|
|range-comparators|prepare|0 / PREPARE_APPROVED|0 / PREPARE_APPROVED|PASS|PASS / PASS / PASS|
|range-union|prepare|0 / PREPARE_APPROVED|0 / PREPARE_APPROVED|PASS|PASS / PASS / PASS|
|range-hyphen|prepare|0 / PREPARE_APPROVED|0 / PREPARE_APPROVED|PASS|PASS / PASS / PASS|
|range-prerelease-floor|prepare|0 / PREPARE_APPROVED|0 / PREPARE_APPROVED|PASS|PASS / PASS / PASS|
|range-wildcard|prepare|0 / PREPARE_APPROVED|0 / PREPARE_APPROVED|PASS|PASS / PASS / PASS|
|range-transitive-warm|prepare|0 / PREPARE_APPROVED|0 / PREPARE_APPROVED|PASS|PASS / PASS / PASS|
|range-direct-outside|prepare|3 / DEPENDENCY_SET_MISMATCH|3 / DEPENDENCY_SET_MISMATCH|PASS|PASS / PASS / PASS|
|range-transitive-outside|prepare|3 / DEPENDENCY_SET_MISMATCH|3 / DEPENDENCY_SET_MISMATCH|PASS|PASS / PASS / PASS|
|range-malformed|prepare|3 / UNSUPPORTED_INPUT|3 / UNSUPPORTED_INPUT|PASS|PASS / PASS / PASS|
|range-dist-tag|prepare|3 / UNSUPPORTED_INPUT|3 / UNSUPPORTED_INPUT|PASS|PASS / PASS / PASS|
|range-alias|prepare|3 / UNSUPPORTED_INPUT|3 / UNSUPPORTED_INPUT|PASS|PASS / PASS / PASS|
|range-root-lock-mismatch|prepare|3 / DEPENDENCY_SET_MISMATCH|3 / DEPENDENCY_SET_MISMATCH|PASS|PASS / PASS / PASS|
|range-archive-lock-mismatch|prepare|3 / DEPENDENCY_SET_MISMATCH|3 / DEPENDENCY_SET_MISMATCH|PASS|PASS / PASS / PASS|
|range-denied-transitive|prepare|3 / DEPENDENCY_DENIED|3 / DEPENDENCY_DENIED|PASS|PASS / PASS / PASS|
|range-peer-unsupported|prepare|3 / UNSUPPORTED_INPUT|3 / UNSUPPORTED_INPUT|PASS|PASS / PASS / PASS|
|cli-prepare|prepare|0 / PREPARE_APPROVED|0 / PREPARE_APPROVED|PASS|PASS / PASS / PASS|
|cli-verify|verify|0 / VERIFY_APPROVED|0 / VERIFY_APPROVED|PASS|PASS / PASS / PASS|
|cli-install|install|0 / INSTALL_APPROVED|0 / INSTALL_APPROVED|PASS|PASS / PASS / PASS|
|cli-build|build|0 / BUILD_APPROVED|0 / BUILD_APPROVED|PASS|PASS / PASS / PASS|
|cli-install-warm|install|0 / INSTALL_APPROVED|0 / INSTALL_APPROVED|PASS|PASS / PASS / PASS|
|cli-build-missing|build|3 / BUNDLE_MISSING|3 / BUNDLE_MISSING|PASS|PASS / PASS / PASS|
|cli-install-altered|install|3 / ARCHIVE_DIGEST_MISMATCH|3 / ARCHIVE_DIGEST_MISMATCH|PASS|PASS / PASS / PASS|
|peer-ordinary-policy-opt-in|prepare|0 / PREPARE_APPROVED|0 / PREPARE_APPROVED|PASS|PASS / PASS / PASS|
|peer-prepare-root|prepare|0 / PREPARE_APPROVED|3 / UNSUPPORTED_INPUT|FAIL / unsupported where noted in lane matrix|PASS / PASS / PASS|
|peer-prepare-transitive|prepare|0 / PREPARE_APPROVED|3 / UNSUPPORTED_INPUT|FAIL / unsupported where noted in lane matrix|PASS / PASS / PASS|
|peer-prepare-scoped|prepare|0 / PREPARE_APPROVED|3 / UNSUPPORTED_INPUT|FAIL / unsupported where noted in lane matrix|PASS / PASS / PASS|
|peer-prepare-nested|prepare|0 / PREPARE_APPROVED|3 / UNSUPPORTED_INPUT|FAIL / unsupported where noted in lane matrix|PASS / PASS / PASS|
|peer-prepare-cyclic|prepare|0 / PREPARE_APPROVED|3 / UNSUPPORTED_INPUT|FAIL / unsupported where noted in lane matrix|PASS / PASS / PASS|
|peer-prepare-transitive-warm|prepare|0 / PREPARE_APPROVED|3 / UNSUPPORTED_INPUT|FAIL / unsupported where noted in lane matrix|PASS / PASS / PASS|
|peer-install-root|install|0 / INSTALL_APPROVED|None / None|FAIL / unsupported where noted in lane matrix|PASS / PASS / PASS|
|peer-install-transitive|install|0 / INSTALL_APPROVED|None / None|FAIL / unsupported where noted in lane matrix|PASS / PASS / PASS|
|peer-install-scoped|install|0 / INSTALL_APPROVED|None / None|FAIL / unsupported where noted in lane matrix|PASS / PASS / PASS|
|peer-install-nested|install|0 / INSTALL_APPROVED|None / None|FAIL / unsupported where noted in lane matrix|PASS / PASS / PASS|
|peer-install-cyclic|install|0 / INSTALL_APPROVED|None / None|FAIL / unsupported where noted in lane matrix|PASS / PASS / PASS|
|peer-install-transitive-warm|install|0 / INSTALL_APPROVED|None / None|FAIL / unsupported where noted in lane matrix|PASS / PASS / PASS|
|peer-build-transitive|build|0 / BUILD_APPROVED|None / None|FAIL / unsupported where noted in lane matrix|PASS / PASS / PASS|
|peer-legacy-policy-refuses|prepare|3 / UNSUPPORTED_INPUT|3 / UNSUPPORTED_INPUT|PASS|PASS / PASS / PASS|
|peer-refuse-missing|prepare|3 / DEPENDENCY_SET_MISMATCH|3 / UNSUPPORTED_INPUT|FAIL / unsupported where noted in lane matrix|PASS / PASS / PASS|
|peer-refuse-incompatible|prepare|3 / DEPENDENCY_SET_MISMATCH|3 / UNSUPPORTED_INPUT|FAIL / unsupported where noted in lane matrix|PASS / PASS / PASS|
|peer-refuse-nearest-shadow|prepare|3 / DEPENDENCY_SET_MISMATCH|3 / UNSUPPORTED_INPUT|FAIL / unsupported where noted in lane matrix|PASS / PASS / PASS|
|peer-refuse-private-child|prepare|3 / DEPENDENCY_SET_MISMATCH|3 / UNSUPPORTED_INPUT|FAIL / unsupported where noted in lane matrix|PASS / PASS / PASS|
|peer-refuse-optional|prepare|3 / UNSUPPORTED_INPUT|3 / UNSUPPORTED_INPUT|PASS|PASS / PASS / PASS|
|peer-refuse-workspace|prepare|3 / UNSUPPORTED_INPUT|3 / UNSUPPORTED_INPUT|PASS|PASS / PASS / PASS|
|peer-refuse-platform|prepare|3 / UNSUPPORTED_INPUT|3 / UNSUPPORTED_INPUT|PASS|PASS / PASS / PASS|
|peer-archive-lock-metadata-mismatch|prepare|3 / DEPENDENCY_SET_MISMATCH|3 / UNSUPPORTED_INPUT|FAIL / unsupported where noted in lane matrix|PASS / PASS / PASS|
|peer-verify-remove-capability|verify|3 / POLICY_MISMATCH|None / None|FAIL / unsupported where noted in lane matrix|PASS / PASS / PASS|
|peer-verify-unknown-capability|verify|3 / UNSUPPORTED_INPUT|None / None|FAIL / unsupported where noted in lane matrix|PASS / PASS / PASS|
|peer-verify-signature-altered|verify|3 / SIGNATURE_INVALID|None / None|FAIL / unsupported where noted in lane matrix|PASS / PASS / PASS|
|peer-verify-receipt-revoked|verify|3 / APPROVAL_REVOKED|None / None|FAIL / unsupported where noted in lane matrix|PASS / PASS / PASS|
|peer-install-archive-missing|install|3 / ARCHIVE_MISSING|None / None|FAIL / unsupported where noted in lane matrix|PASS / PASS / PASS|
|peer-install-archive-altered|install|3 / ARCHIVE_DIGEST_MISMATCH|None / None|FAIL / unsupported where noted in lane matrix|PASS / PASS / PASS|
|peer-refuse-orphan|prepare|3 / DEPENDENCY_SET_MISMATCH|3 / UNSUPPORTED_INPUT|FAIL / unsupported where noted in lane matrix|PASS / PASS / PASS|

All final filesystem/runtime/redaction/locked-fetch assertions pass in all three repeats; independent byte recheck covers 66 installed trees and 276 preserved previous trees. The 21 Jev cases are advisory checks, not 21 installations. No final acceptance skips.

## Offline update review

The frozen contracts and raw results include fixture/setup, expected/actual verdict, reason, exit, input filesystem digests and trapped network calls. Original baseline has no `changes` command: all 72 cases are **unsupported**, never passed or skipped.

|Contract / ID|Expected verdict / exit / reason|Baseline|Final repeat 1 / 2 / 3|
|---|---|---|---|
|v1 / no-change|safe / 0 / UPDATE_REVIEW_COMPLETE|UNSUPPORTED|PASS / PASS / PASS|
|v1 / add-direct|safe / 0 / UPDATE_REVIEW_COMPLETE|UNSUPPORTED|PASS / PASS / PASS|
|v1 / remove-direct|safe / 0 / UPDATE_REVIEW_COMPLETE|UNSUPPORTED|PASS / PASS / PASS|
|v1 / upgrade-direct|safe / 0 / UPDATE_REVIEW_COMPLETE|UNSUPPORTED|PASS / PASS / PASS|
|v1 / downgrade-direct|safe / 0 / UPDATE_REVIEW_COMPLETE|UNSUPPORTED|PASS / PASS / PASS|
|v1 / add-transitive|safe / 0 / UPDATE_REVIEW_COMPLETE|UNSUPPORTED|PASS / PASS / PASS|
|v1 / remove-transitive|safe / 0 / UPDATE_REVIEW_COMPLETE|UNSUPPORTED|PASS / PASS / PASS|
|v1 / upgrade-transitive|safe / 0 / UPDATE_REVIEW_COMPLETE|UNSUPPORTED|PASS / PASS / PASS|
|v1 / nearest-nested-resolution|safe / 0 / UPDATE_REVIEW_COMPLETE|UNSUPPORTED|PASS / PASS / PASS|
|v1 / scoped-direct|safe / 0 / UPDATE_REVIEW_COMPLETE|UNSUPPORTED|PASS / PASS / PASS|
|v1 / dev-dependency|safe / 0 / UPDATE_REVIEW_COMPLETE|UNSUPPORTED|PASS / PASS / PASS|
|v1 / edge-range-change|safe / 0 / UPDATE_REVIEW_COMPLETE|UNSUPPORTED|PASS / PASS / PASS|
|v1 / dependency-source-changed|review / 3 / UPDATE_POLICY_WARN|UNSUPPORTED|PASS / PASS / PASS|
|v1 / same-version-integrity-changed|block / 2 / UPDATE_POLICY_BLOCK|UNSUPPORTED|PASS / PASS / PASS|
|v1 / lifecycle-script-added|review / 3 / UPDATE_POLICY_WARN|UNSUPPORTED|PASS / PASS / PASS|
|v1 / lifecycle-script-removed|review / 3 / UPDATE_POLICY_WARN|UNSUPPORTED|PASS / PASS / PASS|
|v1 / license-changed|review / 3 / UPDATE_POLICY_WARN|UNSUPPORTED|PASS / PASS / PASS|
|v1 / maintainer-snapshot-changed|review / 3 / UPDATE_POLICY_WARN|UNSUPPORTED|PASS / PASS / PASS|
|v1 / provenance-snapshot-changed|review / 3 / UPDATE_POLICY_WARN|UNSUPPORTED|PASS / PASS / PASS|
|v1 / network-finding-added|review / 3 / UPDATE_POLICY_WARN|UNSUPPORTED|PASS / PASS / PASS|
|v1 / credential-finding-added|block / 2 / UPDATE_POLICY_BLOCK|UNSUPPORTED|PASS / PASS / PASS|
|v1 / finding-not-observed|safe / 0 / UPDATE_REVIEW_COMPLETE|UNSUPPORTED|PASS / PASS / PASS|
|v1 / missing-candidate-evidence|review / 3 / UPDATE_EVIDENCE_INCOMPLETE|UNSUPPORTED|PASS / PASS / PASS|
|v1 / missing-baseline-evidence|review / 3 / UPDATE_EVIDENCE_INCOMPLETE|UNSUPPORTED|PASS / PASS / PASS|
|v1 / binding-name-mismatch|review / 3 / UPDATE_EVIDENCE_INCOMPLETE|UNSUPPORTED|PASS / PASS / PASS|
|v1 / binding-version-mismatch|review / 3 / UPDATE_EVIDENCE_INCOMPLETE|UNSUPPORTED|PASS / PASS / PASS|
|v1 / binding-integrity-mismatch|review / 3 / UPDATE_EVIDENCE_INCOMPLETE|UNSUPPORTED|PASS / PASS / PASS|
|v1 / expired-evidence|review / 3 / UPDATE_EVIDENCE_INCOMPLETE|UNSUPPORTED|PASS / PASS / PASS|
|v1 / missing-source-check|review / 3 / UPDATE_EVIDENCE_INCOMPLETE|UNSUPPORTED|PASS / PASS / PASS|
|v1 / scanner-build-differs|review / 3 / UPDATE_EVIDENCE_INCOMPLETE|UNSUPPORTED|PASS / PASS / PASS|
|v1 / scan-policy-differs|review / 3 / UPDATE_EVIDENCE_INCOMPLETE|UNSUPPORTED|PASS / PASS / PASS|
|v1 / malformed-findings|review / 3 / UPDATE_EVIDENCE_INCOMPLETE|UNSUPPORTED|PASS / PASS / PASS|
|v1 / missing-policy|review / 3 / UPDATE_POLICY_UNAVAILABLE|UNSUPPORTED|PASS / PASS / PASS|
|v1 / unknown-policy-action|review / 3 / UPDATE_POLICY_UNAVAILABLE|UNSUPPORTED|PASS / PASS / PASS|
|v1 / lock-v2-unsupported|review / 3 / UPDATE_INPUT_UNSUPPORTED|UNSUPPORTED|PASS / PASS / PASS|
|v1 / unsupported-source|review / 3 / UPDATE_INPUT_UNSUPPORTED|UNSUPPORTED|PASS / PASS / PASS|
|v1 / workspace-unsupported|review / 3 / UPDATE_INPUT_UNSUPPORTED|UNSUPPORTED|PASS / PASS / PASS|
|v1 / peer-unsupported|review / 3 / UPDATE_INPUT_UNSUPPORTED|UNSUPPORTED|PASS / PASS / PASS|
|v1 / optional-unsupported|review / 3 / UPDATE_INPUT_UNSUPPORTED|UNSUPPORTED|PASS / PASS / PASS|
|v1 / missing-edge-target|review / 3 / UPDATE_INPUT_UNSUPPORTED|UNSUPPORTED|PASS / PASS / PASS|
|v1 / range-target-mismatch|review / 3 / UPDATE_INPUT_UNSUPPORTED|UNSUPPORTED|PASS / PASS / PASS|
|v1 / root-manifest-lock-mismatch|review / 3 / UPDATE_INPUT_UNSUPPORTED|UNSUPPORTED|PASS / PASS / PASS|
|v1 / unreachable-lock-entry|review / 3 / UPDATE_INPUT_UNSUPPORTED|UNSUPPORTED|PASS / PASS / PASS|
|v1 / warn-policy|review / 3 / UPDATE_POLICY_WARN|UNSUPPORTED|PASS / PASS / PASS|
|v1 / block-policy|block / 2 / UPDATE_POLICY_BLOCK|UNSUPPORTED|PASS / PASS / PASS|
|v1 / ignore-policy|safe / 0 / UPDATE_REVIEW_COMPLETE|UNSUPPORTED|PASS / PASS / PASS|
|v1 / ignore-cannot-clear-missing-evidence|review / 3 / UPDATE_EVIDENCE_INCOMPLETE|UNSUPPORTED|PASS / PASS / PASS|
|v1 / unmapped-category|review / 3 / UPDATE_POLICY_UNAVAILABLE|UNSUPPORTED|PASS / PASS / PASS|
|-v1.1 / added-lifecycle-policy-block|block / 2 / UPDATE_POLICY_BLOCK|UNSUPPORTED|PASS / PASS / PASS|
|-v1.1 / added-lifecycle-policy-warn|review / 3 / UPDATE_POLICY_WARN|UNSUPPORTED|PASS / PASS / PASS|
|-v1.1 / required-provenance-contradicts-invalid|review / 3 / UPDATE_EVIDENCE_INCOMPLETE|UNSUPPORTED|PASS / PASS / PASS|
|-v1.1 / required-provenance-contradicts-absent|review / 3 / UPDATE_EVIDENCE_INCOMPLETE|UNSUPPORTED|PASS / PASS / PASS|
|-v1.1 / added-invalid-provenance-policy-block|block / 2 / UPDATE_POLICY_BLOCK|UNSUPPORTED|PASS / PASS / PASS|
|-v1.1 / added-absent-provenance-policy-warn|review / 3 / UPDATE_POLICY_WARN|UNSUPPORTED|PASS / PASS / PASS|
|-v1.1 / added-denied-license|block / 2 / UPDATE_POLICY_BLOCK|UNSUPPORTED|PASS / PASS / PASS|
|-v1.1 / unchanged-denied-license|block / 2 / UPDATE_POLICY_BLOCK|UNSUPPORTED|PASS / PASS / PASS|
|-v1.1 / changed-denied-license|block / 2 / UPDATE_POLICY_BLOCK|UNSUPPORTED|PASS / PASS / PASS|
|-v1.1 / malformed-finding-category-control|review / 3 / UPDATE_EVIDENCE_INCOMPLETE|UNSUPPORTED|PASS / PASS / PASS|
|-v1.1 / added-allowed-license-positive|safe / 0 / UPDATE_REVIEW_COMPLETE|UNSUPPORTED|PASS / PASS / PASS|
|-v1.1 / empty-license-unknown|review / 3 / UPDATE_EVIDENCE_INCOMPLETE|UNSUPPORTED|PASS / PASS / PASS|
|-v1.2 / unmapped-constructor-category|review / 3 / UPDATE_POLICY_UNAVAILABLE|UNSUPPORTED|PASS / PASS / PASS|
|-v1.2 / explicit-constructor-category-block|block / 2 / UPDATE_POLICY_BLOCK|UNSUPPORTED|PASS / PASS / PASS|
|-v1.3 / project-os-constraint|review / 3 / UPDATE_INPUT_UNSUPPORTED|UNSUPPORTED|PASS / PASS / PASS|
|-v1.3 / lock-root-cpu-constraint|review / 3 / UPDATE_INPUT_UNSUPPORTED|UNSUPPORTED|PASS / PASS / PASS|
|-v1.3 / locked-package-libc-constraint|review / 3 / UPDATE_INPUT_UNSUPPORTED|UNSUPPORTED|PASS / PASS / PASS|
|-v1.3 / locked-package-os-empty|review / 3 / UPDATE_INPUT_UNSUPPORTED|UNSUPPORTED|PASS / PASS / PASS|
|-v1.3 / locked-package-cpu-null|review / 3 / UPDATE_INPUT_UNSUPPORTED|UNSUPPORTED|PASS / PASS / PASS|
|-v1.3 / project-libc-wrong-type|review / 3 / UPDATE_INPUT_UNSUPPORTED|UNSUPPORTED|PASS / PASS / PASS|
|-v1.3 / lock-root-os-null|review / 3 / UPDATE_INPUT_UNSUPPORTED|UNSUPPORTED|PASS / PASS / PASS|
|-v1.3 / lock-root-libc-empty|review / 3 / UPDATE_INPUT_UNSUPPORTED|UNSUPPORTED|PASS / PASS / PASS|
|-v1.3 / locked-package-cpu-empty|review / 3 / UPDATE_INPUT_UNSUPPORTED|UNSUPPORTED|PASS / PASS / PASS|
|-v1.3 / ordinary-platform-unconstrained-positive|safe / 0 / UPDATE_REVIEW_COMPLETE|UNSUPPORTED|PASS / PASS / PASS|

## Credential-flow regression

Fixture strings are analyzed, never executed. The independent-labelled accuracy gates remain unmet.

|ID|Expected verdict|Baseline verdict / contract pass|Final verdict / contract pass|
|---|---|---|---|
|provider-openai|review|safe / False|review / True|
|provider-anthropic|review|safe / False|review / True|
|api-bracket|review|safe / False|review / True|
|api-camel-case|review|safe / False|review / True|
|api-reflection|review|safe / False|review / True|
|api-destructuring|review|safe / False|review / True|
|api-cross-module|review|safe / False|review / True|
|private-signing-key|review|safe / False|review / True|
|private-encryption-key|review|safe / False|review / True|
|authorization-value|review|safe / False|review / True|
|passphrase-value|review|safe / False|review / True|
|existing-token-control|review|review / True|review / True|
|public-verification-key|safe|safe / True|safe / True|
|api-key-identifier|safe|safe / True|safe / True|
|auth-mode|safe|safe / True|safe / True|
|runtime-mode|safe|safe / True|safe / True|
|local-only-key|safe|safe / True|safe / True|
|quoted-source|safe|safe / True|safe / True|
|comment-example|safe|safe / True|safe / True|
|reassigned-key|safe|safe / True|safe / True|
|shadowed-process|safe|safe / True|safe / True|
|local-fetch-function|safe|safe / True|safe / True|
|legitimate-api-auth|review|safe / False|review / True|
|typescript-fallback|review|review / False|review / True|
|dynamic-module-gap|review|review / False|review / True|
