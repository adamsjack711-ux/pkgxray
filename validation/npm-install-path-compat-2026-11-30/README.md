# npm install path compatibility

This engineering check covers the trusted enforced installer with inert offline
archives. It does not transfer frozen scanner evidence to this implementation.

The unchanged direct/transitive fixture puts the project under the literal path
prefix `pkgxray-install-test space %20 #?-`. On Node 18.20.8/npm 10.8.2, the old
installer truncates its absolute `file:` archive spec to
`/tmp/pkgxray-install-test space/package.json` and fails with `ENOENT`. The same
original fixture passes with npm 10.9.9, 11.20.0, and host npm 12.0.2. Giving npm
only relative generated archive names is insufficient for npm 10.8.2: its parser
also interprets the unescaped staging cwd as a URL. Encoding absolute paths is
insufficient because npm versions encode/decode these paths differently.

The fix gives npm an owned mode-0700 execution directory whose canonical path
contains only ASCII letters, digits, `/`, `.`, `_`, and `-`. Its temporary parent
and every canonical ancestor are checked for ownership and protected shared-write
permissions. Approved archives use SHA-256 basenames, relative file specs, and the
same pinned SHA-256 integrity as their receipts. Cache, home, and npm configs stay
under that execution root. The output is bounded and verified before copying,
then copied without dereferencing links into the existing private project stage
and verified again. Promotion and rollback still use project-filesystem renames.
The temporary hidden npm lock is removed only after rejecting a replaced or
symlinked output root.

Run the complete focused regression set from the checkout:

```sh
node --test test/install.test.js
```

The original minimal failure can be reproduced from the base revision recorded
in `summary.json`, using the unchanged test and installer from that revision:

```sh
node --test --test-name-pattern='enforced install uses real' test/install.test.js
```

Use each cached image ID in `summary.json` with `--pull=never --network=none`, a
read-only checkout mount, and the image's `/usr/local/bin/node`. The recorded
Linux executions used UID 501/GID 20 with a real passwd entry and an executable,
private UID-owned `/tmp` tmpfs. No registry downloads or image pulls were needed.
The first candidate test logs both fixture archive SHA-256s and asserts they
match the copied snapshots, installed approval receipts, and original archive
bytes after installation. Fixture tar timestamps can differ across runs; this is
per-run byte identity, not a claim that independently generated fixture archives
have identical hashes across runtimes.

The new negative cases cover unavailable safe temporary layouts, unsafe shared
parents and ancestors, copy failure, changed copied bytes, copied external links,
symlinked npm output roots (without deleting external metadata), oversized npm
output before copying, changed archive integrity, and explicit cleanup failure
after promotion. Existing lifecycle-script, hostile npm config, receipt, policy,
lockfile, nested dependency, executable link, and rollback controls remain.

`summary.json` records the exact source/test hashes, cached image identities,
observed runtime versions, test totals, archive identities, and log hashes. Raw
commands, baseline source copies, stdout, and stderr remain in the operator's
private validation output. No frozen evidence was edited.

Limits: these are synthetic installer engineering checks, not real target
installs, target code execution, scanner accuracy evidence, a package release, or
a full repository suite. The only focused-suite skip is the existing Windows
rejection test, because these runs are POSIX. Host npm uses the installer's
offline/config/script guards without an OS network sandbox. The additional
verified copy requires temporary disk space on both filesystems; failures stop
before promotion. A cleanup error after successful promotion is explicit and can
leave the newly installed tree and receipt alongside its preserved backup.
