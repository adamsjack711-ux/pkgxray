# Skills XML collection follow-up

The earlier public Skills controls had 83 skipped files across the DOCX and XLSX
captures. Read-only diagnosis found **78 `.xsd` schemas and five `.xml` templates**
excluded solely by the source-extension selection. They were not binary, native,
credential, filesystem-link or budget exclusions. The PDF capture had no omitted
files. These are three correlated, unlabelled snapshots from the same source
commit, not independently certified benign controls.

The fix adds only `.xml` and `.xsd` as candidates for existing bounded UTF-8 text
collection. The shared auditor treats them as neutral text, inspecting their
whole content for instruction overrides rather than only JS-like comments.
Explicit runtime references still select executable behavior regardless of an
XML suffix. No XML parser, entity expansion, schema validation, import resolution,
external fetch or embedded-script/XSLT analysis was added. Existing binary,
credential, link, file-count, per-file and aggregate byte limits remain.

After committing the fix, the same three source pins were planned and scanned
again through the actual offline cohort API. **126 files were collected, zero
skipped**, versus 43 collected and 83 skipped before. All three now have complete
collection within the declared scope. All three remain REVIEW with mandatory
unsupported-behavior holds and no installation authority. There were zero errors
or unprocessed cases. No target code, package manager, build or installation ran;
no network acquisition or Jev call/upload was requested.

[summary.json](summary.json) preserves both runtime identities, all three source
pins, aggregate counts, diagnostic categories and private-record/runner-test log
hashes. The baseline remains unchanged. The after run used clean committed source
`4ce6510` in an isolated worktree; its runtime build differs from the earlier
baseline. The older baseline also predates the unrelated Python metadata fix.
Only the original captured bytes were reused, with no case replacement.

The private manifest, plan and result remain alongside the original captures in
the private validation directory. No source payloads, raw diagnostic path lists
or XML documents are redistributed here. The cohort CLI sequence was:

```sh
node scripts/validate-surface-cohort.js --manifest <private-capture>/manifest-skills-xml-followup.json --timeout-ms 60000 --output <private-capture>/skills-xml-followup-plan.json
node scripts/validate-surface-cohort.js --manifest <private-capture>/manifest-skills-xml-followup.json --run --timeout-ms 60000 --output <private-capture>/skills-xml-followup-results.json
```

Validation: 142 focused tests passed, including XML body/comment instruction
overrides, neutral examples, runtime-referenced XML-as-JS behavior, literal entity
references, binary/credential/link exclusions and budgets. Lint/browser parity and
the 88-case calibration gate passed. This targeted compatibility check adds
collection coverage, not malware accuracy, recall, false-positive rates or safe
execution claims. The pre-test scorecard is not automatically increased.
