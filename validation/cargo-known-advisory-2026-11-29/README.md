# Cargo known-advisory integration check

One exact-version inventory candidate, selected from an official Rust security
advisory before the run, was checked on the revision/build in
[summary.json](summary.json). Its synthetic Cargo.lock input and private plan
were frozen before both modes. No detector, threshold, label or expected version
changed between modes.

| Mode | Candidates | REVIEW | BLOCK | Matching advisory records |
| --- | ---: | ---: | ---: | ---: |
| Vulnerability queries disabled | 1 | 1 | 0 | 0 |
| Default vulnerability query enabled | 1 | 0 | 1 | 2 |

The two matching records concern the same selected dependency; they are not two
independent malware detections. The enabled run completed its advisory query and
retained installationApproval=false. The disabled run retained its explicit
unchecked-advisory/behavior holds.

This validates exact Cargo identity lookup and advisory-to-verdict integration.
**It does not test malware-byte acquisition, native source behavior, execution,
archive integrity or static malware detection.** No package archive or payload
source was acquired, and only the synthetic lockfile was collected. An advisory
BLOCK cannot substitute for a successful source-detection check. No recall,
false-positive rate or safety estimate is reported, and maturity scores remain
unchanged.

Raw package/query mapping, official-label reference, input and API responses stay
in the restricted private validation directory. Public evidence contains only
aggregate outcomes and receipt hashes, consistent with
[the security policy](../../SECURITY.md). No compiler, target code, installer or
Jev review ran; the only external check queried public dependency identities.
