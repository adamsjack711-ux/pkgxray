# Public Cargo artifact smoke check

Source tested: `a8324892aeb30a85cfca163d1a4c71d1e97f664b` on
`feat/cargo-artifact-verification`. Exact scanner build identity, Node version,
archive SHA-256, options, outcome and coverage are in [results.json](results.json).
This is the isolated Cargo implementation checkout, not a claim that a later
integrated or published archive has been validated by this record.

One predetermined public crate, `itoa@1.0.14`, was acquired from the public
crates.io download endpoint. Its expected SHA-256 was copied from the exact
version record at `https://index.crates.io/it/oa/itoa` into a synthetic Cargo.lock.
The index record hash is retained; no registry index authentication, independent
benign label or publisher identity was established. No sample substitution or
source/detector tuning was performed.

The `.crate` checksum matched:
`d75a2a4b1b190afb6f5425f10f6a8f959d2ea0b9c2b1d79553551850539e4674`.
The expected archive root and generated Cargo.toml name/version matched.
Ten supported text files (24,160 bytes) were collected without omissions for
this small artifact. The scanner remained REVIEW with a mandatory unmodeled
Rust/Go behavior finding. Vulnerability checks were deliberately disabled to
isolate artifact acquisition/integrity/source handling. Installation approval
was false; no Cargo/compiler/interpreter/target source ran. No Jev review was
requested, and no source was uploaded. Quarantine was removed after scanning.

This smoke check establishes one successful acquisition path and local checksum
consistency. It is not malware detection accuracy, a false-positive estimate,
complete project dependency coverage, Go h1 verification, publisher trust, or
native/runtime safety. Windows tar-path handling is implemented but was not
executed on this macOS ARM64 host.

To reproduce from the tested source, create a temporary Cargo.lock with this
single record and call `scanRustGo(lockPath, {verifyArtifacts:true,
vulnerabilityCheck:false})`:

```toml
version = 4

[[package]]
name = "itoa"
version = "1.0.14"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "d75a2a4b1b190afb6f5425f10f6a8f959d2ea0b9c2b1d79553551850539e4674"
```

The runner reads package content as data only. Do not invoke Cargo against the
fixture to reproduce this static smoke check.
