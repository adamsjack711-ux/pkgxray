Verdict: **BLOCK**
Grade: **F** (59/100)

Block installation: 1 high-severity finding(s) require rejection or deep manual investigation.

Package: `charcode-child-process`

Block because:
- **HIGH concealed-runtime-execution** — Static decoding reveals a hidden global eval or encoded child_process launcher immediately used for execution. (`index.js`)
- **MEDIUM behavioral-coverage** — Behavioral analysis is incomplete; collected source bytes do not establish semantic coverage. (`index.js`, `index.js`)
- **INFO dynamic-require** — Loads a module by a computed (non-literal) name — can hide a network / exec sink from static analysis. (`index.js`)
- **INFO missing-metadata** — Provenance metadata (npm registry / GitHub) absent or weak; cross-checks skipped. (`package.json`, `NPM_METADATA`, `GITHUB_METADATA`)

Parameter grades:
- `installHooks`: A+ (100/100, weight 10%)
- `codeExecution`: F (20/100, weight 15%)
- `dataAccess`: A+ (100/100, weight 15%)
- `networkExposure`: A+ (100/100, weight 15%)
- `persistence`: A+ (100/100, weight 10%)
- `obfuscation`: A+ (100/100, weight 10%)
- `knownVulnerabilities`: A+ (100/100, weight 15%)
- `provenance`: B (85/100, weight 10%)
- `injectionResistance`: A+ (100/100, weight 10%)
- `evidenceCompleteness`: A- (90/100, weight 5%)

Findings:
- **HIGH - concealed-runtime-execution** in `index.js`: Static de-obfuscation revealed an encoded child_process loader followed by process execution. Concealing the executor or privileged module name while immediately invoking it is a high-confidence loader shape.
  Evidence (derived view): `const cp=require("child_process");cp.exec(process.argv[2])`
  Original source: `index.js`, lines 1–1, UTF-16 offsets 17–86 (end exclusive).
  Projection: `js-static-expression`. The displayed derived text is not a literal original-source excerpt.
- **MEDIUM - flow-analysis-gap** in `index.js`: Sensitive-flow analysis is incomplete: dynamic module load (CallExpression). The cited location requires review.
  Evidence: `const cp=require(String.fromCharCode(99,104,105,108,100,95,112,114,111,99,101,115,115));cp.exec(pro`
- **MEDIUM - unresolved-runtime-execution** in `index.js`: Runtime execution coverage is incomplete: computed module specifier.
  Evidence: `const cp=require(String.fromCharCode(99,104,105,108,100,95,112,114,111,99,101,115,115));cp.exec(pro`
- **INFO - missing-metadata** in `GITHUB_METADATA`: Supply-chain reputation and repository consistency could not be checked.
  Evidence: `GITHUB_METADATA was not provided.`
- **INFO - code-execution** in `index.js`: Uses child_process / shell execution. Common in build tools and CLIs.
  Evidence: `require("child_process")`
- **INFO - dynamic-require** in `index.js`: Loads a module by a computed (non-literal) name. Common in legitimate plugin loaders; recorded but not gating on its own (no bulk-env harvest or suspicious destination in the same file).
  Evidence: `const cp=require(String.fromCharCode(99,104,105,108,100,95,112,114,111,99,101,115,115));cp.exec(pro`
- **INFO - missing-metadata** in `NPM_METADATA`: Supply-chain reputation and repository consistency could not be checked.
  Evidence: `NPM_METADATA was not provided.`
- **INFO - supply-chain-signal** in `package.json`: Missing repository metadata reduces provenance confidence.
  Evidence: `"repository" field is missing.`
