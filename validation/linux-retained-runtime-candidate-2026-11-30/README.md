# Scoped Linux retained-runtime checks

Two supplementary checks passed using existing cached Linux arm64 Node images.
**The full packed-runner matrix remains not run in both profiles:** the slim
images lack `/usr/bin/git`, which that runner requires for clean-source checks.
No Git stub, donor utility, package install or image download replaced it.

| Cached image ID | Observed Node | Full packed runner | Supplementary retained-runtime check |
| --- | --- | --- | --- |
| `sha256:c3de60bf2f9dd0ac6370e6117950ff62d6e339527e7472301c9c78a017978392` | v22.23.3 | Not run: missing Git | Passed |
| `sha256:d6aa754f16b3197301076f047b5def2f02ea1dbbc2ca920407d46d7ec7f87b20` | v24.21.0 | Not run: missing Git | Passed |

The selected denominator is two profiles. Full-runner counts are **zero
attempted/results/errors, two not run**, with both prerequisite holds retained.
The separate supplementary counts are **two attempted, two passed, zero failed
or skipped**. These do not replace the 30-module, 23-CLI or SDK matrix in the
[macOS candidate checkpoint](../release-reconciliation-candidate-2026-11-30/README.md).

## Exact input and performed checks

- Frozen trusted source: `73656012e60643163a165fcee72db68b636d95a3`.
- Unpublished package metadata: **1.6.0**.
- Retained archive SHA-256: `313843426eebe8986affb919d8b40b04dc39d41aa6263ffacaaa38d835687b77`, **676,034 bytes**.
- Source and extracted build ID: `00afba6f3ed115e02a44faa622c95e865b3918034801e7e02407883b2c46597b`.

Each container verified the archive hash before extraction, matched source and
packed build IDs, and compared all **27** modular auditor/CLI files byte for
byte. Actual `scripts/check-packed-runtime.js` then passed Compose REVIEW without
installation approval, bundle help/range/missing-bundle refusal, and both MCP
launchers with inert SAFE/BLOCK evidence. Source-bearing fixtures were synthetic
text inspected as data; they were not installed or executed.

The container runs used `--pull=never`, `--network=none`, a read-only container
root, read-only frozen-source/archive mounts, all capabilities dropped and
`no-new-privileges`. Limits were two CPUs, 1 GiB memory, 256 PIDs and 256 MiB
of temporary storage. A host 120-second watchdog, capped pipes and bounded
cleanup owned the Docker child; direct-child close and container cleanup were
confirmed. No live Jev, external original cases, installation or target-code
execution occurred. This is not a hostile-code OS-sandbox certification.

Only the retained-runtime helper ran. Cargo/Go/pinned-Action acquisition SDKs,
full CLI/SDK matrices and full test suites were **not** exercised in these images.
The local Docker daemon's Linux arm64 profiles do not certify bare-metal, x86,
Windows, all Node versions or universal platform support. Image IDs identify the
cached inputs; no new image publisher/signature verification is claimed.

[Summary](summary.json) preserves the distinct counts and scopes;
[manifest](manifest.json) binds it by SHA-256. Public metadata contains no private
paths, source bodies, labels or per-case identities. Nothing was published and
no empirical result, accuracy estimate or maturity point transfers to this
candidate from these checks.
