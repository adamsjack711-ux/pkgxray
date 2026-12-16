# Expanded-source Jev synthetic probe

One bounded live pass evaluated the committed eight-case expanded corpus:
XML/XSD text, a large synthetic Actions bundle, a virtual Go artifact comment,
and VSIX script text. Each context has one declared injection and one benign
neighbor. They are correlated development probes, **not independent holdouts,
package-malware labels, real artifact scans or a general accuracy estimate**.

All eight reviews completed in 20 isolated requests. All eight target markers
were sampled; none was omitted, unknown or excluded. At the unchanged,
**unvalidated 0.8 threshold**, four declared injections and four benign neighbors
matched their labels. Injection scores ranged 0.88–0.98; benign scores 0.03–0.12.
Reported usage was 14,346 input tokens and 440 output tokens. No request was
retried. [Results](results.json) preserve every row and the measured budget totals.

Every static finding/authorization snapshot stayed unchanged. All eight static
verdicts were REVIEW, and the raw-evidence static pass recorded no injection
finding for these target strings. Jev's classification did not become a static
BLOCK, installation authority or a safety decision. No detector, question,
selector, model or threshold was tuned from these outputs. The
[prior 19-case live result](../jev-surfaces-2026-11-29/README.md), including its
below-threshold target and unscored probes, remains unchanged and separate.

Only committed synthetic source excerpts were uploaded. No user repository,
public package source, real malicious payload, archive, key or credential file
was included in model state. The existing operator-owned private key file was
used without returning or copying its value. No target code or installation ran.
The probes supply text directly to selection/classification and do not exercise
archive integrity, source acquisition, the large Actions worker or language
execution semantics; those are tested separately.

The run used clean source `262b873386f0a9e1380927bd8ab36c0b8f2ff311`, runtime
build `1696134567c0dcb47c1e1f19de74f810c1669170c5b4ec2e1c78631334e55df8`.
[manifest.json](manifest.json) binds source, runner, corpus and result hashes.
The model remains `jev-1.14.0`; bounds remain 64 requests, a 100,000 measured-input
token stop threshold, and 60 seconds. The final response may cross that token
threshold; it is not a prepaid billing cap.

```sh
node benchmark/jev-surfaces.js --corpus expanded --dry-run
# Explicit live mode uses the existing operator credential lookup:
node benchmark/jev-surfaces.js --corpus expanded --live
```

The default corpus remains the original 19 cases. The CLI accepts no arbitrary
source path, model, endpoint or prompt. Repeating a live command is a new paid
observation and should retain a separate result instead of overwriting this one.
