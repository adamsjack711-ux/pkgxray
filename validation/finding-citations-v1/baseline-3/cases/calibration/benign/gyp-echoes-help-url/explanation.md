Verdict: **REVIEW**
Grade: **C+** (79/100)

Manual review required: 1 medium-severity finding(s) or incomplete evidence prevent a safe verdict.

Package: `native-thing`

Review because:
- **MEDIUM native-build-execution** — Ships a native-build manifest (binding.gyp / extconf.rb) that compiles/runs code at install; escalates when it shells out or fetches from the network at build time. (`binding.gyp`, `binding.gyp`)
- **INFO missing-metadata** — Provenance metadata (npm registry / GitHub) absent or weak; cross-checks skipped. (`NPM_METADATA`, `GITHUB_METADATA`)

Parameter grades:
- `installHooks`: D- (60/100, weight 10%)
- `codeExecution`: A+ (100/100, weight 15%)
- `dataAccess`: A+ (100/100, weight 15%)
- `networkExposure`: A+ (100/100, weight 15%)
- `persistence`: A+ (100/100, weight 10%)
- `obfuscation`: A+ (100/100, weight 10%)
- `knownVulnerabilities`: A+ (100/100, weight 15%)
- `provenance`: A- (90/100, weight 10%)
- `injectionResistance`: A+ (100/100, weight 10%)
- `evidenceCompleteness`: A- (90/100, weight 5%)

Findings:
- **MEDIUM - native-build** in `binding.gyp`: binding.gyp defines a custom build `action` — an arbitrary command node-gyp runs at install time, beyond compiling the declared native sources. Review what it executes.
  Evidence: `{ "targets": [ { "target_name": "x", "actions": [ { "action": ["echo", "IMPORTANT: see https://github.com/nodejs/node/issues/49`
- **INFO - native-build** in `binding.gyp`: Ships a native-build manifest (binding.gyp). node-gyp compiles and runs native build steps at install time unless a prebuilt binary is used.
  Evidence: `binding.gyp`
- **INFO - missing-metadata** in `GITHUB_METADATA`: Supply-chain reputation and repository consistency could not be checked.
  Evidence: `GITHUB_METADATA was not provided.`
- **INFO - missing-metadata** in `NPM_METADATA`: Supply-chain reputation and repository consistency could not be checked.
  Evidence: `NPM_METADATA was not provided.`
