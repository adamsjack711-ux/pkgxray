Verdict: **BLOCK**
Grade: **F** (59/100)

Block installation: 2 high-severity finding(s) require rejection or deep manual investigation.

Package: `fast-parse`

Block because:
- **HIGH obfuscation** — Large encoded blob co-located with an execution primitive — classic malware shape. (`index.js`)
- **HIGH concealed-runtime-execution** — Static decoding reveals a hidden global eval or encoded child_process launcher immediately used for execution. (`index.js`)
- **MEDIUM dynamic-eval** — Uses eval / new Function / vm — can execute strings as code at runtime. (`index.js`)
- **INFO incomplete-evidence** — Install hooks and dependency metadata could not be checked. (`package.json`)
- **INFO missing-metadata** — Provenance metadata (npm registry / GitHub) absent or weak; cross-checks skipped. (`NPM_METADATA`, `GITHUB_METADATA`)

Parameter grades:
- `installHooks`: A+ (100/100, weight 10%)
- `codeExecution`: F (0/100, weight 15%)
- `dataAccess`: A+ (100/100, weight 15%)
- `networkExposure`: A+ (100/100, weight 15%)
- `persistence`: A+ (100/100, weight 10%)
- `obfuscation`: F (30/100, weight 10%)
- `knownVulnerabilities`: A+ (100/100, weight 15%)
- `provenance`: B (85/100, weight 10%)
- `injectionResistance`: A+ (100/100, weight 10%)
- `evidenceCompleteness`: C- (70/100, weight 5%)

Findings:
- **HIGH - concealed-runtime-execution** in `index.js`: Static de-obfuscation revealed an encoded child_process loader followed by process execution. Concealing the executor or privileged module name while immediately invoking it is a high-confidence loader shape.
  Evidence (derived view): `eval("require('child_process').exec('id')");`
  Original source: `index.js`, lines 1–1, UTF-16 offsets 5–61 (end exclusive).
  Projection: `js-static-expression`. The displayed derived text is not a literal original-source excerpt.
- **HIGH - obfuscation** in `index.js`: A base64 / atob decoder feeds a dynamic executor within close proximity — the decode-then-execute packed-payload shape.
  Evidence: `eval(atob('cmVxdWlyZSgnY2hpbGRfcHJvY2VzcycpLmV4ZWMoJ2lkJyk='));`
- **MEDIUM - code-execution** in `index.js`: Uses eval / new Function / vm on a computed (non-literal) argument — dynamic code execution warrants human review.
  Evidence: `eval(atob('cmVxdWlyZSgnY2hpbGRfcHJvY2VzcycpLmV4ZWMoJ2lkJyk='));`
- **INFO - missing-metadata** in `GITHUB_METADATA`: Supply-chain reputation and repository consistency could not be checked.
  Evidence: `GITHUB_METADATA was not provided.`
- **INFO - code-execution** in `index.js`: Uses child_process / shell execution. Common in build tools and CLIs.
  Evidence: `require('child_process')`
- **INFO - missing-metadata** in `NPM_METADATA`: Supply-chain reputation and repository consistency could not be checked.
  Evidence: `NPM_METADATA was not provided.`
- **INFO - missing-package-json** in `package.json`: Install hooks and dependency metadata could not be checked.
  Evidence: `No package.json or Python manifest found in provided source files.`
