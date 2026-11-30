# Python wheel metadata warning follow-up

The auditor previously recognized Python source-distribution manifests but missed
wheel `.dist-info/METADATA`, causing an irrelevant INFO `missing-package-json`
finding. The PyPI-only correction recognizes one well-formed top-level metadata
header with matching supplied name/version. Absent, ambiguous, malformed or
mismatching metadata retains the existing signal. Wheel acquisition's separate
identity and RECORD validation and Python's mandatory behavioral hold remain.

The same eight exact-version controls from the earlier public run were acquired
again after the fix. All eight archive SHA-256 values matched the original run;
all eight RECORD checks verified. The INFO warning count fell from eight to zero.
All eight remained REVIEW, with zero errors or high/critical findings. The one
Python source-analysis resource limit remains. [Comparison](comparison.json)
binds both builds and result hashes; [results](results.json) retain the new run.

This is a targeted before/after check of a known metadata issue, not a new
independent evaluation. The earlier 25-wheel baseline and eight-wheel baseline
remain unchanged. No detector threshold, expected verdict or behavioral limit
was tuned. No install, import or target program ran; no source was uploaded to
Jev. Controls remain unlabelled, so no accuracy or safety rate is inferred.

The run used clean source `f8571e18b7865ed78872cde5bec8d079d05145d8` and build
`f120f1d1e97ccf4378d7fd2558cbb4cdfe7dae500544e0a14db995e8aad4248e`.

```sh
node scripts/validate-python-public.js --run-network --output new-followup.json
```
