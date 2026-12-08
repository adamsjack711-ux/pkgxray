# Explicit retained scanner archive checks

This maintainer harness exercises an already retained scanner artifact. It is
not a product CLI/MCP/SDK archive override, target acquisition route, publication
or installation approval. The normal fresh-pack runner remains
`scripts/validate-scanner-package.js`; both routes invoke the same post-pack
CLI/MCP/SDK checks.

```sh
node scripts/validate-retained-scanner-package.js --run \
  --archive "$trusted_archive" \
  --archive-sha256 "$trusted_archive_sha256" \
  --source-root "$trusted_source_root" \
  --source-revision "$trusted_source_revision" \
  --source-build-id "$trusted_source_build" \
  --output "$private_output"
```

The operator supplies all exact pins independently. Paths must be absolute and
canonical; hashes/revisions are full lowercase hex. No registry lookup, digest
learning, archive fallback, custom transport, source replacement or alternate
executable is accepted. Omit arguments for a non-executing plan. The retained
route initially supports POSIX test hosts only.

## Validation and handoff

A genuine Git check verifies the trusted source revision and clean tracked and
untracked state, with global/system config disabled and hooks/fsmonitor disabled.
The harness itself must be clean and have the same runtime build, though its
Git revision may differ because scripts/tests are not packaged runtime. Both
harness and runtime-candidate revisions are recorded separately.

The mandatory archive SHA-256 is verified on stable, canonical, single-link raw
bytes before decompression. The initial supported subset is **one gzip member,
USTAR00 regular files only**, matching the retained canonical package. Optional
gzip headers, concatenated members, trailing compressed data, directories,
PAX/GNU extensions, links, devices and sparse formats are unsupported. This
narrow subset is not a general tar extractor.

Before materializing any entry or importing extracted SDK code, the reader
checks gzip CRC/size/footer, tar checksums and strict numeric fields, portable
names/prefixes, case-folded duplicates, file/parent collisions, member padding,
two zero end blocks and zero-only trailing tar padding. Every file must be
Git-listed and byte-identical to a stable canonical NOFOLLOW single-link regular
file under the trusted source root. Unknown or mismatching entries fail rather
than fall back to files from the checkout. The complete extracted runtime build
must then equal the independently supplied source build.

Only validated regular file bytes are written into a fresh private directory.
Outputs use exclusive 0600 creation, fsync, descriptor readback and post-close
stable-byte checks. A foreign replacement is preserved; uncertain or failed
owned-output cleanup is an explicit error. Source files and the archive are
rechecked after the full harness. These checks do not supply an atomic OS
snapshot or a hostile-code sandbox.

Bounds are fixed: 32 MiB compressed, 64 MiB expanded via the inflater's output
cap, 8 MiB/file, 32 MiB aggregate file data, 2,000 entries, 1,024-byte paths, depth 32 and at most 16,000 case-folded
path-prefix entries.
Runtime build hashing walks at most 4,000 entries with the same path-depth and
per-file bounds, rejects ignored/untracked runtime files before reading their
contents, and caps aggregate runtime bytes at 64 MiB. Tests may lower archive
ceilings but cannot raise them. A 120-second cooperative
run deadline covers bounded file/JSON/hash work and child commands. Child
commands hard-stop their POSIX process group on timeout/output failure, destroy
local pipe readers and settle after direct-child close. SDK worker threads and
existing fixed trusted archive utilities retain the original fixture boundaries.
No target package, lifecycle hook, compiler or original-case program runs.

The full private result contains synthetic fixture identifiers and should not
be published directly. Keep archive/output parents canonical, owned and 0700;
input and output files are regular single-link 0600. CLI errors contain fixed
categories rather than private paths or source text. Public evidence should
project aggregate counts, exact source/build/archive identities and explicit
errors/not-run states only.

## Frozen epochs and interpretation

The initial integration branch is based on runtime source
`73656012e60643163a165fcee72db68b636d95a3`, build
`00afba6f3ed115e02a44faa622c95e865b3918034801e7e02407883b2c46597b`.
Its original 30-module/23-CLI/three-MCP/three-declared-flow scope is preserved.
A newer harness with additional fixtures/modules must be associated with its
own matching runtime build; it must not silently reinterpret this older epoch.

This route makes it possible to test the exact retained 208-file archive rather
than infer its behavior from a different 211-file pack with common-file parity.
The external digest binds bytes, not a publisher or detection accuracy. Test
support, a fixture pass or an archive comparison grants no release, installation,
universal-platform or maturity-point claim.
