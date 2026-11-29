# Final closure iteration: baseline vs candidate

All114cases. The original84 and initial29contracts are unchanged; the separate frozenv1.1adds one orphan case. [Complete setup, expected and actual records](full-matrix.json).

| ID | Stage | Baseline exit / reason | Candidate exit / reason | Pass | Expected filesystem | Expected network |
| --- | --- | --- | --- | --- | --- | --- |
| prepare-direct-clean | prepare | 0 / PREPARE_APPROVED | 0 / PREPARE_APPROVED | PASS | previous-install-unchanged | approved-fixture-registry-only |
| prepare-direct-warm | prepare | 0 / PREPARE_APPROVED | 0 / PREPARE_APPROVED | PASS | previous-install-unchanged | approved-fixture-registry-only |
| prepare-transitive-clean | prepare | 0 / PREPARE_APPROVED | 0 / PREPARE_APPROVED | PASS | previous-install-unchanged | approved-fixture-registry-only |
| prepare-transitive-warm | prepare | 0 / PREPARE_APPROVED | 0 / PREPARE_APPROVED | PASS | previous-install-unchanged | approved-fixture-registry-only |
| prepare-denied-transitive | prepare | 3 / DEPENDENCY_DENIED | 3 / DEPENDENCY_DENIED | PASS | previous-install-unchanged | approved-fixture-registry-only |
| prepare-missing-evidence | prepare | 3 / REQUIRED_EVIDENCE_MISSING | 3 / REQUIRED_EVIDENCE_MISSING | PASS | previous-install-unchanged | approved-fixture-registry-only |
| prepare-stale-evidence | prepare | 3 / REQUIRED_EVIDENCE_STALE | 3 / REQUIRED_EVIDENCE_STALE | PASS | previous-install-unchanged | approved-fixture-registry-only |
| prepare-registry-outage | prepare | 3 / REGISTRY_UNAVAILABLE | 3 / REGISTRY_UNAVAILABLE | PASS | previous-install-unchanged | approved-fixture-registry-only |
| prepare-unsupported-source | prepare | 3 / UNSUPPORTED_INPUT | 3 / UNSUPPORTED_INPUT | PASS | previous-install-unchanged | approved-fixture-registry-only |
| prepare-unsupported-lock-v2 | prepare | 3 / UNSUPPORTED_INPUT | 3 / UNSUPPORTED_INPUT | PASS | previous-install-unchanged | approved-fixture-registry-only |
| verify-approved | verify | 0 / VERIFY_APPROVED | 0 / VERIFY_APPROVED | PASS | previous-install-unchanged | none |
| verify-lock-change | verify | 3 / LOCKFILE_MISMATCH | 3 / LOCKFILE_MISMATCH | PASS | previous-install-unchanged | none |
| verify-manifest-input-change | verify | 3 / PROJECT_MANIFEST_MISMATCH | 3 / PROJECT_MANIFEST_MISMATCH | PASS | previous-install-unchanged | none |
| verify-policy-change | verify | 3 / POLICY_MISMATCH | 3 / POLICY_MISMATCH | PASS | previous-install-unchanged | none |
| verify-archive-missing | verify | 3 / ARCHIVE_MISSING | 3 / ARCHIVE_MISSING | PASS | previous-install-unchanged | none |
| verify-archive-altered | verify | 3 / ARCHIVE_DIGEST_MISMATCH | 3 / ARCHIVE_DIGEST_MISMATCH | PASS | previous-install-unchanged | none |
| verify-receipt-missing | verify | 3 / APPROVAL_MISSING | 3 / APPROVAL_MISSING | PASS | previous-install-unchanged | none |
| verify-receipt-expired | verify | 3 / APPROVAL_EXPIRED | 3 / APPROVAL_EXPIRED | PASS | previous-install-unchanged | none |
| verify-receipt-revoked | verify | 3 / APPROVAL_REVOKED | 3 / APPROVAL_REVOKED | PASS | previous-install-unchanged | none |
| verify-manifest-altered | verify | 3 / SIGNATURE_INVALID | 3 / SIGNATURE_INVALID | PASS | previous-install-unchanged | none |
| verify-signature-altered | verify | 3 / SIGNATURE_INVALID | 3 / SIGNATURE_INVALID | PASS | previous-install-unchanged | none |
| verify-signer-unknown | verify | 3 / SIGNER_UNKNOWN | 3 / SIGNER_UNKNOWN | PASS | previous-install-unchanged | none |
| verify-signer-revoked | verify | 3 / SIGNER_REVOKED | 3 / SIGNER_REVOKED | PASS | previous-install-unchanged | none |
| verify-trust-missing | verify | 3 / TRUST_MISSING | 3 / TRUST_MISSING | PASS | previous-install-unchanged | none |
| verify-trust-stale | verify | 3 / TRUST_STALE | 3 / TRUST_STALE | PASS | previous-install-unchanged | none |
| verify-policy-missing | verify | 3 / POLICY_MISSING | 3 / POLICY_MISSING | PASS | previous-install-unchanged | none |
| verify-policy-stale | verify | 3 / POLICY_STALE | 3 / POLICY_STALE | PASS | previous-install-unchanged | none |
| verify-incomplete-bundle | verify | 3 / DEPENDENCY_SET_MISMATCH | 3 / DEPENDENCY_SET_MISMATCH | PASS | previous-install-unchanged | none |
| verify-bundle-expired | verify | 3 / BUNDLE_EXPIRED | 3 / BUNDLE_EXPIRED | PASS | previous-install-unchanged | none |
| verify-scanner-untrusted | verify | 3 / SCANNER_UNTRUSTED | 3 / SCANNER_UNTRUSTED | PASS | previous-install-unchanged | none |
| verify-approval-policy-binding | verify | 3 / APPROVAL_BINDING_MISMATCH | 3 / APPROVAL_BINDING_MISMATCH | PASS | previous-install-unchanged | none |
| verify-receipt-unsupported | verify | 3 / APPROVAL_INVALID | 3 / APPROVAL_INVALID | PASS | previous-install-unchanged | none |
| verify-archive-symlink | verify | 3 / UNSUPPORTED_INPUT | 3 / UNSUPPORTED_INPUT | PASS | previous-install-unchanged | none |
| verify-rotated-signer | verify | 0 / VERIFY_APPROVED | 0 / VERIFY_APPROVED | PASS | previous-install-unchanged | none |
| install-direct-clean | install | 0 / INSTALL_APPROVED | 0 / INSTALL_APPROVED | PASS | approved-bytes | none |
| install-direct-warm | install | 0 / INSTALL_APPROVED | 0 / INSTALL_APPROVED | PASS | approved-bytes | none |
| install-transitive-clean | install | 0 / INSTALL_APPROVED | 0 / INSTALL_APPROVED | PASS | approved-bytes | none |
| install-transitive-warm | install | 0 / INSTALL_APPROVED | 0 / INSTALL_APPROVED | PASS | approved-bytes | none |
| install-failure-preserves-previous | install | 3 / ARCHIVE_DIGEST_MISMATCH | 3 / ARCHIVE_DIGEST_MISMATCH | PASS | previous-install-unchanged | none |
| install-bundle-missing | install | 3 / BUNDLE_MISSING | 3 / BUNDLE_MISSING | PASS | previous-install-unchanged | none |
| build-approved-offline | build | 0 / BUILD_APPROVED | 0 / BUILD_APPROVED | PASS | approved-bytes | none |
| build-bundle-missing | build | 3 / BUNDLE_MISSING | 3 / BUNDLE_MISSING | PASS | previous-install-unchanged | none |
| build-denied-input | build | 3 / APPROVAL_REVOKED | 3 / APPROVAL_REVOKED | PASS | previous-install-unchanged | none |
| jev-off | jev | 0 / ADVISORY_ONLY | 0 / ADVISORY_ONLY | PASS | previous-install-unchanged | none |
| jev-on | jev | 0 / ADVISORY_ONLY | 0 / ADVISORY_ONLY | PASS | previous-install-unchanged | none |
| jev-unavailable | jev | 0 / ADVISORY_ONLY | 0 / ADVISORY_ONLY | PASS | previous-install-unchanged | none |
| jev-timeout | jev | 0 / ADVISORY_ONLY | 0 / ADVISORY_ONLY | PASS | previous-install-unchanged | none |
| jev-malformed | jev | 0 / ADVISORY_ONLY | 0 / ADVISORY_ONLY | PASS | previous-install-unchanged | none |
| jev-unsupported-claim | jev | 0 / ADVISORY_ONLY | 0 / ADVISORY_ONLY | PASS | previous-install-unchanged | none |
| jev-bad-citation | jev | 0 / ADVISORY_ONLY | 0 / ADVISORY_ONLY | PASS | previous-install-unchanged | none |
| jev-install-parity-off | install | 0 / INSTALL_APPROVED | 0 / INSTALL_APPROVED | PASS | approved-bytes | none |
| jev-install-parity-on | install | 0 / INSTALL_APPROVED | 0 / INSTALL_APPROVED | PASS | approved-bytes | none |
| jev-install-parity-unavailable | install | 0 / INSTALL_APPROVED | 0 / INSTALL_APPROVED | PASS | approved-bytes | none |
| jev-install-parity-timeout | install | 0 / INSTALL_APPROVED | 0 / INSTALL_APPROVED | PASS | approved-bytes | none |
| jev-install-parity-malformed | install | 0 / INSTALL_APPROVED | 0 / INSTALL_APPROVED | PASS | approved-bytes | none |
| jev-install-parity-unsupported-claim | install | 0 / INSTALL_APPROVED | 0 / INSTALL_APPROVED | PASS | approved-bytes | none |
| jev-install-parity-bad-citation | install | 0 / INSTALL_APPROVED | 0 / INSTALL_APPROVED | PASS | approved-bytes | none |
| verify-bundle-revoked | verify | 3 / BUNDLE_REVOKED | 3 / BUNDLE_REVOKED | PASS | previous-install-unchanged | none |
| verify-bundle-revoked-reformatted | verify | 3 / BUNDLE_REVOKED | 3 / BUNDLE_REVOKED | PASS | previous-install-unchanged | none |
| range-caret | prepare | 0 / PREPARE_APPROVED | 0 / PREPARE_APPROVED | PASS | previous-install-unchanged | approved-fixture-registry-only |
| range-tilde | prepare | 0 / PREPARE_APPROVED | 0 / PREPARE_APPROVED | PASS | previous-install-unchanged | approved-fixture-registry-only |
| range-x-range | prepare | 0 / PREPARE_APPROVED | 0 / PREPARE_APPROVED | PASS | previous-install-unchanged | approved-fixture-registry-only |
| range-comparators | prepare | 0 / PREPARE_APPROVED | 0 / PREPARE_APPROVED | PASS | previous-install-unchanged | approved-fixture-registry-only |
| range-union | prepare | 0 / PREPARE_APPROVED | 0 / PREPARE_APPROVED | PASS | previous-install-unchanged | approved-fixture-registry-only |
| range-hyphen | prepare | 0 / PREPARE_APPROVED | 0 / PREPARE_APPROVED | PASS | previous-install-unchanged | approved-fixture-registry-only |
| range-prerelease-floor | prepare | 0 / PREPARE_APPROVED | 0 / PREPARE_APPROVED | PASS | previous-install-unchanged | approved-fixture-registry-only |
| range-wildcard | prepare | 0 / PREPARE_APPROVED | 0 / PREPARE_APPROVED | PASS | previous-install-unchanged | approved-fixture-registry-only |
| range-transitive-warm | prepare | 0 / PREPARE_APPROVED | 0 / PREPARE_APPROVED | PASS | previous-install-unchanged | approved-fixture-registry-only |
| range-direct-outside | prepare | 3 / DEPENDENCY_SET_MISMATCH | 3 / DEPENDENCY_SET_MISMATCH | PASS | previous-install-unchanged | approved-fixture-registry-only |
| range-transitive-outside | prepare | 3 / DEPENDENCY_SET_MISMATCH | 3 / DEPENDENCY_SET_MISMATCH | PASS | previous-install-unchanged | approved-fixture-registry-only |
| range-malformed | prepare | 3 / UNSUPPORTED_INPUT | 3 / UNSUPPORTED_INPUT | PASS | previous-install-unchanged | approved-fixture-registry-only |
| range-dist-tag | prepare | 3 / UNSUPPORTED_INPUT | 3 / UNSUPPORTED_INPUT | PASS | previous-install-unchanged | approved-fixture-registry-only |
| range-alias | prepare | 3 / UNSUPPORTED_INPUT | 3 / UNSUPPORTED_INPUT | PASS | previous-install-unchanged | approved-fixture-registry-only |
| range-root-lock-mismatch | prepare | 3 / DEPENDENCY_SET_MISMATCH | 3 / DEPENDENCY_SET_MISMATCH | PASS | previous-install-unchanged | approved-fixture-registry-only |
| range-archive-lock-mismatch | prepare | 3 / DEPENDENCY_SET_MISMATCH | 3 / DEPENDENCY_SET_MISMATCH | PASS | previous-install-unchanged | approved-fixture-registry-only |
| range-denied-transitive | prepare | 3 / DEPENDENCY_DENIED | 3 / DEPENDENCY_DENIED | PASS | previous-install-unchanged | approved-fixture-registry-only |
| range-peer-unsupported | prepare | 3 / UNSUPPORTED_INPUT | 3 / UNSUPPORTED_INPUT | PASS | previous-install-unchanged | approved-fixture-registry-only |
| cli-prepare | prepare | 0 / PREPARE_APPROVED | 0 / PREPARE_APPROVED | PASS | previous-install-unchanged | approved-fixture-registry-only |
| cli-verify | verify | 0 / VERIFY_APPROVED | 0 / VERIFY_APPROVED | PASS | previous-install-unchanged | none |
| cli-install | install | 0 / INSTALL_APPROVED | 0 / INSTALL_APPROVED | PASS | approved-bytes | none |
| cli-build | build | 0 / BUILD_APPROVED | 0 / BUILD_APPROVED | PASS | approved-bytes | none |
| cli-install-warm | install | 0 / INSTALL_APPROVED | 0 / INSTALL_APPROVED | PASS | approved-bytes | none |
| cli-build-missing | build | 3 / BUNDLE_MISSING | 3 / BUNDLE_MISSING | PASS | previous-install-unchanged | none |
| cli-install-altered | install | 3 / ARCHIVE_DIGEST_MISMATCH | 3 / ARCHIVE_DIGEST_MISMATCH | PASS | previous-install-unchanged | none |
| peer-ordinary-policy-opt-in | prepare | 0 / PREPARE_APPROVED | 0 / PREPARE_APPROVED | PASS | previous-install-unchanged | approved-fixture-registry-only |
| peer-prepare-root | prepare | 3 / UNSUPPORTED_INPUT | 0 / PREPARE_APPROVED | PASS | previous-install-unchanged | approved-fixture-registry-only |
| peer-prepare-transitive | prepare | 3 / UNSUPPORTED_INPUT | 0 / PREPARE_APPROVED | PASS | previous-install-unchanged | approved-fixture-registry-only |
| peer-prepare-scoped | prepare | 3 / UNSUPPORTED_INPUT | 0 / PREPARE_APPROVED | PASS | previous-install-unchanged | approved-fixture-registry-only |
| peer-prepare-nested | prepare | 3 / UNSUPPORTED_INPUT | 0 / PREPARE_APPROVED | PASS | previous-install-unchanged | approved-fixture-registry-only |
| peer-prepare-cyclic | prepare | 3 / UNSUPPORTED_INPUT | 0 / PREPARE_APPROVED | PASS | previous-install-unchanged | approved-fixture-registry-only |
| peer-prepare-transitive-warm | prepare | 3 / UNSUPPORTED_INPUT | 0 / PREPARE_APPROVED | PASS | previous-install-unchanged | approved-fixture-registry-only |
| peer-install-root | install | 3 / UNSUPPORTED_INPUT (unsupported setup) | 0 / INSTALL_APPROVED | PASS | approved-bytes | none |
| peer-install-transitive | install | 3 / UNSUPPORTED_INPUT (unsupported setup) | 0 / INSTALL_APPROVED | PASS | approved-bytes | none |
| peer-install-scoped | install | 3 / UNSUPPORTED_INPUT (unsupported setup) | 0 / INSTALL_APPROVED | PASS | approved-bytes | none |
| peer-install-nested | install | 3 / UNSUPPORTED_INPUT (unsupported setup) | 0 / INSTALL_APPROVED | PASS | approved-bytes | none |
| peer-install-cyclic | install | 3 / UNSUPPORTED_INPUT (unsupported setup) | 0 / INSTALL_APPROVED | PASS | approved-bytes | none |
| peer-install-transitive-warm | install | 3 / UNSUPPORTED_INPUT (unsupported setup) | 0 / INSTALL_APPROVED | PASS | approved-bytes | none |
| peer-build-transitive | build | 3 / UNSUPPORTED_INPUT (unsupported setup) | 0 / BUILD_APPROVED | PASS | approved-bytes | none |
| peer-legacy-policy-refuses | prepare | 3 / UNSUPPORTED_INPUT | 3 / UNSUPPORTED_INPUT | PASS | previous-install-unchanged | approved-fixture-registry-only |
| peer-refuse-missing | prepare | 3 / UNSUPPORTED_INPUT | 3 / DEPENDENCY_SET_MISMATCH | PASS | previous-install-unchanged | approved-fixture-registry-only |
| peer-refuse-incompatible | prepare | 3 / UNSUPPORTED_INPUT | 3 / DEPENDENCY_SET_MISMATCH | PASS | previous-install-unchanged | approved-fixture-registry-only |
| peer-refuse-nearest-shadow | prepare | 3 / UNSUPPORTED_INPUT | 3 / DEPENDENCY_SET_MISMATCH | PASS | previous-install-unchanged | approved-fixture-registry-only |
| peer-refuse-private-child | prepare | 3 / UNSUPPORTED_INPUT | 3 / DEPENDENCY_SET_MISMATCH | PASS | previous-install-unchanged | approved-fixture-registry-only |
| peer-refuse-optional | prepare | 3 / UNSUPPORTED_INPUT | 3 / UNSUPPORTED_INPUT | PASS | previous-install-unchanged | approved-fixture-registry-only |
| peer-refuse-workspace | prepare | 3 / UNSUPPORTED_INPUT | 3 / UNSUPPORTED_INPUT | PASS | previous-install-unchanged | approved-fixture-registry-only |
| peer-refuse-platform | prepare | 3 / UNSUPPORTED_INPUT | 3 / UNSUPPORTED_INPUT | PASS | previous-install-unchanged | approved-fixture-registry-only |
| peer-archive-lock-metadata-mismatch | prepare | 3 / UNSUPPORTED_INPUT | 3 / DEPENDENCY_SET_MISMATCH | PASS | previous-install-unchanged | approved-fixture-registry-only |
| peer-verify-remove-capability | verify | 3 / UNSUPPORTED_INPUT (unsupported setup) | 3 / POLICY_MISMATCH | PASS | previous-install-unchanged | none |
| peer-verify-unknown-capability | verify | 3 / UNSUPPORTED_INPUT (unsupported setup) | 3 / UNSUPPORTED_INPUT | PASS | previous-install-unchanged | none |
| peer-verify-signature-altered | verify | 3 / UNSUPPORTED_INPUT (unsupported setup) | 3 / SIGNATURE_INVALID | PASS | previous-install-unchanged | none |
| peer-verify-receipt-revoked | verify | 3 / UNSUPPORTED_INPUT (unsupported setup) | 3 / APPROVAL_REVOKED | PASS | previous-install-unchanged | none |
| peer-install-archive-missing | install | 3 / UNSUPPORTED_INPUT (unsupported setup) | 3 / ARCHIVE_MISSING | PASS | previous-install-unchanged | none |
| peer-install-archive-altered | install | 3 / UNSUPPORTED_INPUT (unsupported setup) | 3 / ARCHIVE_DIGEST_MISMATCH | PASS | previous-install-unchanged | none |
| peer-refuse-orphan | prepare | 3 / UNSUPPORTED_INPUT | 3 / DEPENDENCY_SET_MISMATCH | PASS | previous-install-unchanged | approved-fixture-registry-only |
