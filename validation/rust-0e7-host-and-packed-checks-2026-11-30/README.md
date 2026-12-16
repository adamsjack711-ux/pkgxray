# Rust 0e7 host checks and initial packed-harness failure

The integrated Rust import/OsString update and conservative alias fix were frozen at source `18ace5734261bfeeffd90b04cb12b3e94b3585c4`. The actual full host suite passed 1,999 of 2,004 tests, with five skips and zero failures; lint passed. All 1,487 tracked source files matched Git bytes before and after those checks.

One offline, ignore-scripts pack produced the retained scanner archive recorded below. The first strict retained run failed with `packed-rust-build-script`; its failure, raw pipes, source snapshots and unchanged archive remain retained. No completed SDK/CLI/MCP group counts or packed success are claimed.

One separate bounded diagnostic verified all 209 archive files against the frozen source before importing the scanner, then scanned only the same handwritten inert fixture in plain and Jev-preview modes. It confirmed that the new harness confused raw Cargo role references with public projected flow counts, and complete file capture with incomplete behavioral coverage. The expected Rust argument-flow fact and original bytes were present. Full plain/preview static report, source coverage and authorization equality passed. Mandatory unsupported-behavior and dependency holds remained; installation authorization stayed false. No denied external attempt was logged, and owned children closed with their groups gone.

The harness is being corrected separately. This checkpoint does not claim a corrected packed run, Linux verification, original-case accuracy, a score increase or release readiness. Historical db7 artifacts remain unchanged. Both maturity scores remain 7/10.
