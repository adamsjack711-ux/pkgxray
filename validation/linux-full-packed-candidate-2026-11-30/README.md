# Frozen candidate Linux full packed matrix

The actual full packed scanner runner passed in three Linux arm64 runtime
profiles using genuine Git and frozen source
`73656012e60643163a165fcee72db68b636d95a3`, build
`00afba6f3ed115e02a44faa622c95e865b3918034801e7e02407883b2c46597b`.
This is unpublished 1.6.0 engineering evidence, not an accuracy or maturity award.

| Node | npm | Git | Result |
| --- | --- | --- | --- |
| v18.20.8 | 10.8.2 | 2.39.5 | Full packed runner passed |
| v22.23.3 | 10.9.9 | 2.39.5 | Full packed runner passed |
| v26.13.1 | 11.20.0 | 2.39.5 | Full packed runner passed |

The denominator is **three selected profiles, three results, zero errors and
zero not run**. Each actual invocation passed 30 runtime-module, 23 CLI, three
MCP-child, two Cargo-library, one pinned-Action-library, three declared-flow SDK,
four Rust control-flow SDK and six Actions input-flow SDK checks. These repeat
synthetic fixtures across environments, not independent malware observations.

## Exact archive distinction

All three profiles produced and exercised the same Linux archive:
`fb8dfe54a7dc09ef300c42596b472c9e39b0088d564ed3bb1019b1abdd546344`,
**680,897 bytes / 211 files**. A retained second pack in each profile matched
its actual-run archive digest exactly.

This is **not** the earlier macOS archive
`313843426eebe8986affb919d8b40b04dc39d41aa6263ffacaaa38d835687b77`
(**208 files**). Bounded raw-byte comparison verified all 208 common files were
identical, none were missing or changed, and Linux added only:

- `components/compose/README.md`
- `docs/README.md`
- `services/local-vm/README.md`

Host npm 12.0.2 and Linux npm 10/11 were observed; the cause of the packlist
difference was not established. File parity is not a substitute for executing
the canonical 208-file archive. Its complete Linux matrix remains pending.

## Tooling provenance, failures and execution boundaries

Pinned official runtime images were used with the pre-existing trusted
preparation image's genuine Debian Git. Node 18/26 runtime images were downloaded;
Node 22 was cached. Exact base/derived image IDs, Dockerfile hashes, tool paths,
binary SHA-256 hashes and observed versions are in [summary.json](summary.json).
The cached Git root shares the verified Node22 base-layer prefix but has no OCI
provenance labels; no additional image-publisher authentication is claimed.

Three attempted Git setup builds failed **before apt started** because the
Docker bridge device was unavailable. They remain retained; no Git packages were
installed in this batch. The offline cached-Git/runtime-copy route then had one
Node26 preflight failure for missing `libatomic.so.1`. Copying that exact required
library from the same pinned official Node26 runtime, with matching SHA-256,
resolved that environment prerequisite. Two earlier metadata-query errors also
remain recorded. Setup failures are distinct from matrix execution results.
No Docker daemon/lab network was changed, no Git stub was supplied and no audited
target was installed.

A genuine standalone local Git clone, without alternates or linked object files,
was verified at the exact source commit and build. Hooks/fsmonitor were disabled;
pre/post Git checks used disabled global/system configuration. The frozen runner
used fresh private HOME directories and no system Git config was present.
Source was clean before and after all runs and mounted read-only. No original
private-case directory was mounted.

Actual matrix execution used `--pull=never`, `--network=none`, a read-only
container root, reset entrypoint/workdir, a minimal environment, two CPUs,
2 GiB memory, 512 PIDs and 512 MiB temporary storage. The unchanged packed runner
had its 120-second task bound; the host owned a 180-second watchdog, capped pipes,
bounded cleanup and confirmed Docker-child close/container removal. Guards
reported zero denied external attempts. Trusted hash-bound archive utilities
were allowed only in the existing library fixture boundaries. No lifecycle,
audited-target execution, installation, external request or live Jev occurred.
These controls are not a universal or hostile-code sandbox certification.

The [earlier blocked 22/24 profiles and scoped supplemental passes](../linux-retained-runtime-candidate-2026-11-30/README.md)
remain unchanged. Neither this later tooling batch nor these frozen-736 results
are relabelled as tests of a future changed reader or final published release.
[Manifest](manifest.json) binds the aggregate; no private paths, source bodies,
labels or per-case identities are public. Historical evidence and scores remain
unchanged.
