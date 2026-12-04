# Private Cargo cohort capture and offline replay

The public validation runner keeps its existing default offline plan and explicit
`--run-network` behavior. Optional capture/replay applies only to the original five
controls: itoa 1.0.14, ryu 1.0.19, memchr 2.7.4, unicode-ident 1.0.16 and cfg-if 1.0.0.
The optional modes also require the original archive SHA-256 values recorded in
`validation/cargo-public-2026-11-29/results.json`; they never substitute packages or
update these checksums. Current index metadata may differ, but its exact selected
version must still assert the original archive checksum.

The original run deleted its staging directory. Those original captures are
unavailable. Implementing this feature is not a reacquisition or a replay of those
original inputs. Any later acquisition must receive its own dated record.

## Capture

When deliberately running a new network acquisition, add a **new**, private,
canonical path whose parent already exists:

```sh
node scripts/validate-cargo-public.js --run-network \
  --capture-dir /absolute/canonical/private/new-cargo-capture \
  --output /absolute/canonical/private/new-capture-report.json
```

The runner creates a directory with mode 0700 and new files with mode 0600.
It retains the bounded UTF-8 index response text returned by the HTTP client,
not compressed wire bytes, and exact checksum-verified `.crate` archive bytes.
It writes `manifest.json` last, only after all five receipts and all five archives
have been retained and reread successfully. Existing directories/files, symlinks,
hardlinked files, changed inode/canonical bindings, unexpected permissions and
oversized inputs fail closed. A failed capture can leave a private partial
directory without a manifest; it cannot be resumed or silently reused.

The report's `capture.complete` describes retention completeness. It does not
claim complete artifact/source inspection, benign behavior, installation approval
or publisher authentication. Native behavior remains unsupported. Scan results
and their coverage remain separate. The report includes the runner/helper hashes,
source/build identities, original pin-set hash and completed manifest SHA-256.
Keep that manifest hash independently of the private capture directory.

## Replay

Use the completed capture report's exact `capture.manifestSha256`:

```sh
node scripts/validate-cargo-public.js \
  --replay-dir /absolute/canonical/private/new-cargo-capture \
  --manifest-sha256 "64-lowercase-hex-characters-from-capture-report" \
  --output /absolute/canonical/private/new-replay-report.json
```

Replay cannot be combined with network/capture flags. It checks the externally
pinned manifest before parsing it, requires the fixed five identities in order,
reconstructs each pin from its retained receipt and checks each archive against
both that receipt and the immutable original checksum. It verifies all five before
starting any scan. Invalid or missing capture inputs produce five explicit
`not-run` errors, retaining the selected denominator.

The private `artifactOptions.downloadFile` seam supplies only retained buffers
for the scanner's exact fixed Cargo API download URLs. No registry acquisition,
DNS validation, OSV, Jev, compiler, installation or target execution is requested.
Changing capture files after preflight cannot change those retained buffers.
Scans use the existing archive/source limits and 20-second per-case abort signal;
replay does not broaden runtime source support. The in-process inert fixture seam
used by tests is unavailable from CLI/MCP arguments.

Each receipt is at most 2 MiB, each compressed archive at most 8 MiB and the
manifest at most 32 KiB: at most 50 MiB plus the manifest across exactly five
controls. Existing extraction limits remain 32 MiB expanded and 2,000 entries per
archive, 200 source files / 8 MiB source budget and 256 KiB per source file.
Stable descriptor/path checks detect observed changes around bounded reads and
writes. They do not provide an atomic filesystem sandbox against concurrent
same-user filesystem mutation.

Reports contain categorical findings and coverage, not source excerpts or receipt
contents. Private capture payloads stay outside the repository. Neither control
cohort results nor replay establish detection accuracy or safety.
