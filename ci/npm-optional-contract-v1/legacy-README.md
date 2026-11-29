# Legacy suite loopback infrastructure adapter

This adapter changes fixture infrastructure only. It executes the original
`ci/npm-bundle-v1/run-candidate.py` and `ci/npm-bundle-compat-v1/run.py` scenario,
mutation and assertion code. Exact text matches guard the infrastructure edits;
an upstream layout change requires review. Frozen matrices, expected outcomes,
original runners and independent recheckers are never rewritten.

Every Docker operation uses `--network none`. During explicit preparation only,
a trusted fixture process binds HTTPS443 on `127.0.0.1` in the same container.
The fixture hostnames map explicitly to that loopback address. This replaces the
broken Docker bridge/veth path, without an external registry or proxy. The real
worker uses the original entrypoint or the same capability-dropping `setpriv`
sequence; its UID, capability, no-new-privileges, mount, network and filesystem
observations are measured by the original jobs. The trusted TLS fixture server
is separate root scaffolding; no package source is executed by it.

Offline jobs retain the original entrypoints, have no registry server/mount, and
must observe the signing key absent. Original acquisition-path, audit-reason,
byte-inventory, lifecycle-marker, runtime and network assertions remain intact.
Work directories and scanner snapshots retain their original layout for the
existing independent checkers and evidence compiler.

The hardened adapter stages operator input copies outside writable work, then
populates a fresh native Docker volume with root-owned0444 public documents.
The same volume is mounted readonly at both `/operator` and `/work/operator`;
no writable host-backed alias remains reachable by the worker. Only preparation
receives a fixture signing key, owned1000/mode0600 inside that readonly volume.
Every operation captures before/after unprivileged stat, mountinfo, W_OK,
write-open refusal and harmless chmod-same-mode denial, including raw syscall
traces. Public document hashes must match the independent snapshots. Keys are
never hashed in this proof. Exact private volumes are removed after each job.
The frozen additional boundary contract is `legacy-boundary-v1.json`; recheck
it using `legacy-recheck-boundary.py` with explicit raw report paths.

Earlier bridge-free runs using a host-backed overlapping operator bind are
provisional: on the observed virtiofs host the `/work/operator` alias remained
writable despite `/operator` being readonly. Those raw reports remain immutable
and are catalogued by `PROVISIONAL-WRITABLE-ALIAS.json`; their functional success
is insufficient release evidence. Use fresh hardened run labels and source-bound
checks rather than reclassifying those earlier results.

For a diagnostic against the exact historical source:

```sh
python3 ci/npm-optional-contract-v1/legacy-run.py --suite legacy --label UNIQUE-legacy --case install-direct-clean --source 116589c0adc6837e2fca06adeb48427d35d883cf
python3 ci/npm-optional-contract-v1/legacy-run.py --suite peers --label UNIQUE-peers --case peer-prepare-root --source 116589c0adc6837e2fca06adeb48427d35d883cf
```

For complete runs, omit `--case` and supply the exact committed candidate SHA.
The legacy suite automatically includes all 84 original v1/v2 cases; the peer
suite includes its original 30 cases. Repeat with fresh labels three times only
after the candidate source is committed. A diagnostic subset cannot satisfy a
complete-suite denominator. Timing and mutant modes are deliberately refused.

The raw report gains `infrastructureAdapter` metadata containing original and
adapted runner hashes, adapter file hashes, network method and any case filter.
Original report fields and case expectations remain available unchanged. Run the
original independent audit/trace and archive/file recheckers against these raw
reports before compiling new source-bound readiness evidence. This infrastructure
adaptation is not proof of a hosted workflow, additional platforms, real package
accuracy or Socket parity.
