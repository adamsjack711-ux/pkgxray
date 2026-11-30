# Conditional Go source-linkage controls

The committed scanner reran the same three previously captured, unlabelled Go
source controls after adding the narrow standard-library environment-to-POST
reader. The existing offline cohort runner planned the fixed selection,
confirmed every original snapshot pin, and scanned all three. It performed no
new acquisition, network request, compiler invocation, target execution or Jev
upload. Sources and detailed receipts remain private.

All three results were REVIEW, with zero new `go-environment-http-post`
findings, zero scan errors and zero skipped or truncated files. The collector
read 129 files in total. Collection totals do not measure Go semantic coverage;
the runner's aggregate projection does not include the new reader's separate
grammar coverage. REVIEW does not confirm malware detection or safety.

[The aggregate receipt](summary.json) records the committed source revision,
runtime build ID, frozen manifest hash and private result hash. The controls
have no independently established benign/malicious labels, so these observations
support no accuracy or false-positive claim. Inert positive and nearby negative
fixtures test the supported grammar separately. No real malicious sample was
used to develop this reader.

The [scope documentation](../../docs/experimental/rust-go-scans.md#narrow-go-environment-to-http-source-linkage)
describes the conditional source fact, its primary standard-library references,
resource bounds, abstentions and remaining native/build/graph holds.
