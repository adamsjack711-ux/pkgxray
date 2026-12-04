# Five public Cargo artifact controls

Five exact-version unlabelled controls were fixed in the committed runner before
network acquisition: itoa 1.0.14, ryu 1.0.19, memchr 2.7.4, unicode-ident 1.0.16
and cfg-if 1.0.0. Every selected registry index pin was observed before any
artifact scan. No case was replaced. [Plan](plan.json), [original results](results.json)
and [derived totals](summary.json) retain the exact identities and hashes.

All five archive SHA-256 values matched the exact registry records copied into
synthetic Cargo.lock files. Four manifests passed identity inspection and text
collection; these yielded 66 files / 365,759 bytes. The fifth, memchr, was held at
manifest inspection. All five decisions were REVIEW, with zero BLOCKs and zero
scan exceptions. **The runner exited 1 because one artifact inspection remained
incomplete.** The result field `summary.verified` counts four fully inspected
artifacts; five archive checksums matched, as the individual checksum fields show.

Read-only diagnosis of memchr's checksum-matching archive found a generated
Cargo.toml with matching name/version and a triple-quoted multiline description.
The conservative identity parser rejects triple-quoted TOML anywhere. The root
manifest hash and categorical cause are recorded in `summary.json`. Replacing
only that description with a scalar in memory made the diagnostic identity check
pass. This did not modify the acquired archive, scanner, saved baseline or
scanner test expectations. Its source was not accepted by the original scan.
Existing tests deliberately cover this restriction. This is a compatibility gap,
not evidence of a checksum or actual declared-identity mismatch.

The fixed runner uses bounded HTTPS index requests to index.crates.io, with
public-address DNS checks, a 2-MiB response cap and a 15-second request deadline.
Each actual scanner invocation retains the existing Cargo artifact limits and
receives a 20-second abort signal. Source is staged privately, inspected as data
and removed afterward. No Cargo build, target code, installation, advisory query,
Jev call or upload ran. Registry consistency does not authenticate a publisher;
native execution and the complete dependency graph remain unmodeled. These
controls do not measure malware accuracy, false-positive rate or safety.

The original run used clean source `72591d2250834ae31b0d83fd60415656f3958f6c`
and runtime build `1fe7febd1cdb4dc88694a9be9c7a6509e16f8924fdfc2fad30cd081c01acddfc`.
The subsequent Python metadata change is a different build; this baseline was
not rewritten or silently rerun after that change.

```sh
node scripts/validate-cargo-public.js --output new-plan.json
node scripts/validate-cargo-public.js --run-network --output new-results.json
node --test test/cargo-public-validation.test.js
```

Default mode makes no network request. Explicit network mode retains index errors,
scan errors and incomplete artifact checks; existing output is never overwritten.
Only categorical findings, coverage counts, input identities and hashes are
returned, without source snippets or raw error bodies.
