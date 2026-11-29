# Authenticated changes v1 acceptance contract

This separate frozen contract covers 28 local producer and authenticated comparison cases. It is frozen before runtime implementation at baseline `bafd45ba3789118887c93288ca07a5bbfca885e9`. Existing raw comparison and bundle contracts remain unchanged. Baseline authenticated commands are unsupported, counted explicitly as unsupported rather than passed or skipped.

The producer scans exact inert archive bytes from a local location-to-path index and signs complete observations using an explicitly selected protected key. The verifier independently receives project directories, scan/review policies and trusted public keys. A signature proves the observation came from a configured signer; it does not approve installation or prove package safety. Unknown maintainer and provenance evidence remains unavailable.

Each case specifies its fixture mutation, command template, exact exit and reason, output existence and unchanged project/network/lifecycle outcomes in `contract.json`. Producer output paths start absent. Verifier cases create valid snapshots first and apply one isolated mutation. Resigned test mutations use only disposable fixture keys. No real credentials or paid/live model calls are used. Failure results must not echo submitted source or metadata markers. Tests preserve the original expected outcomes; fixes add separate versioned contracts rather than editing this one.

The harness will invoke the CLI, observe exit/JSON/output bytes, hash project trees before and after, and run local fixture-only checks. Network instrumentation is evidence of observed requests, not an operating-system isolation claim. A managed Linux network namespace is required for a stronger boundary claim. Runtime preloading and strict JSON ambiguity tests remain separate hardening checks, not implied successes here.

Protected PR Action integration, native platform coverage and malicious trusted signer resistance are outside this v1 contract. Offline trust can only reflect revocations already received. The old raw mode remains caller-supplied observations and retains its explicit trust limitation.

Contract digest verification: `shasum -a 256 -c benchmark/authenticated-changes-v1/contract.sha256` from this directory, or run `shasum -a 256 -c contract.sha256` inside `benchmark/authenticated-changes-v1`.
