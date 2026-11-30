Verdict: **BLOCK**
Grade: **F** (59/100)

Block installation: 1 high-severity finding(s) require rejection or deep manual investigation.

Block because:
- **HIGH hidden-local-loader** — A concealed local Node subprocess reaches a specific file with corroborating loader or sensitive-behavior evidence. (`index.js`)
- **MEDIUM structural-obfuscation** — A runtime string-table loader conceals computed module loads through rotation or flattened control flow. (`extended/worker.min.js`)
- **MEDIUM behavioral-coverage** — Behavioral analysis is incomplete; collected source bytes do not establish semantic coverage. (`extended/worker.min.js`)
- **INFO dynamic-require** — Loads a module by a computed (non-literal) name — can hide a network / exec sink from static analysis. (`extended/worker.min.js`)
- **INFO missing-metadata** — Provenance metadata (npm registry / GitHub) absent or weak; cross-checks skipped. (`package.json`, `NPM_METADATA`, `GITHUB_METADATA`)

Parameter grades:
- `installHooks`: A+ (100/100, weight 10%)
- `codeExecution`: F (20/100, weight 15%)
- `dataAccess`: A+ (100/100, weight 15%)
- `networkExposure`: A+ (100/100, weight 15%)
- `persistence`: A+ (100/100, weight 10%)
- `obfuscation`: D (65/100, weight 10%)
- `knownVulnerabilities`: A+ (100/100, weight 15%)
- `provenance`: B (85/100, weight 10%)
- `injectionResistance`: A+ (100/100, weight 10%)
- `evidenceCompleteness`: A- (90/100, weight 5%)

Findings:
- **HIGH - hidden-local-loader** in `index.js`: Runtime code starts a concealed local Node process (detached, windowsHide, stdio:ignore, unref). Its resolved target extended/worker.min.js carries structural-obfuscation evidence.
  Evidence: `index.js -> extended/worker.min.js (detached, windowsHide, stdio:ignore, unref)`
- **MEDIUM - structural-obfuscation** in `extended/worker.min.js`: Runtime code combines a string table, rotation or flattened control flow, and computed module loading. This conceals capabilities; minification alone does not trigger this finding.
  Evidence: `extended/worker.min.js: rotated/flattened string table with 1 computed module load(s)`
- **MEDIUM - unresolved-runtime-execution** in `extended/worker.min.js`: Runtime execution coverage is incomplete: computed module specifier.
  Evidence: `util','a','b','c','d','e','f'];words.push(words.shift());function word(i){return words[i]}require(word(0));`
- **INFO - dynamic-require** in `extended/worker.min.js`: Loads a module by a computed (non-literal) name. Common in legitimate plugin loaders; recorded but not gating on its own (no bulk-env harvest or suspicious destination in the same file).
  Evidence: `util','a','b','c','d','e','f'];words.push(words.shift());function word(i){return words[i]}require(word(0));`
- **INFO - missing-metadata** in `GITHUB_METADATA`: Supply-chain reputation and repository consistency could not be checked.
  Evidence: `GITHUB_METADATA was not provided.`
- **INFO - code-execution** in `index.js`: Uses child_process / shell execution. Common in build tools and CLIs.
  Evidence: `require('child_process')`
- **INFO - missing-metadata** in `NPM_METADATA`: Supply-chain reputation and repository consistency could not be checked.
  Evidence: `NPM_METADATA was not provided.`
- **INFO - supply-chain-signal** in `package.json`: Missing repository metadata reduces provenance confidence.
  Evidence: `"repository" field is missing.`
