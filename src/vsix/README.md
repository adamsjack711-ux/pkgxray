# Minimal existing VSIX comparison snapshot

These core modules were copied from the existing uncommitted local VSIX prototype
in the `pkgxray-vsix-review` worktree. `SNAPSHOT.json` records original SHA-256
hashes and explicit local adaptations. The source worktree was not modified.

This directory contains no UI, HTTP server, watcher, history store or desktop
application. It is used by [the trusted host adapter](../../src/vsix-scan.js).
The static comparison/analysis workers stay offline; optional Jev calls occur
only in the host adapter after static comparison finishes.

See [adapter scope and validation](../../docs/experimental/vsix-jev-adapter.md).


The integration packages these modules under `src/vsix/`, which also makes them
part of the recursive scanner build fingerprint. `SNAPSHOT.json` retains the
original prototype location and hashes, separately from this runtime location.
