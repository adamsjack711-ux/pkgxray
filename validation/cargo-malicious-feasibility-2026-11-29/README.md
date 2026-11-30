# Cargo malicious-case metadata feasibility

Three package candidates from two correlated incidents have primary malicious
labels in [the Rust security team's advisory](https://blog.rust-lang.org/2022/05/10/malicious-crate-rustdecimal/)
and [the crates.io team's incident report](https://blog.rust-lang.org/2025/12/05/crates.io-malicious-crates-finch-rust-and-sha-rust/).
This check attempted to establish exact original version/checksum pins before
acquiring source. The selection rule forbids replacement packages, repaired
versions and source mirrors.

No exact pins were established. The three OSV advisory GETs succeeded but
provided no enumerated version list. Current official sparse-index requests
returned three HTTP404 responses. Bounded official-index history requests
succeeded with empty lists. These observations do not establish that no original
can exist elsewhere; they leave this acquisition route unresolved.

The denominator is **three metadata candidates, zero pinned artifacts, zero
artifact acquisition attempts, zero scans and three not-run candidates**. These
are metadata limitations, not scanner errors, malware detections or confirmed
misses. No recall or safety score can be computed. Unavailable originals were
retained rather than replaced with easier samples.

[summary.json](summary.json) records aggregate counts and private receipt hashes.
Raw per-candidate receipts remain outside git under the private validation
root with restricted permissions. No payload, compiler, target program,
installer, scanner or Jev review ran in this metadata check. Existing synthetic
and real-source scanner evidence remains separate and unchanged.
