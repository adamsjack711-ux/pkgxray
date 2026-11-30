# Workspace workflow source identity fix

Release review found two source-collection gaps in the previous **ae7** runtime. The workspace workflow reader admitted hardlinked files, and its final check did not compare the named path's device/inode with the opened file. Both affect the original text later eligible for Jev preview or an explicitly requested live review; mandatory installation holds do not prevent unintended source collection.

An owned inert reproduction confirmed that text outside the selected project, hardlinked as a workflow, entered captured source and keyless preview. No real secret, original corpus, model request or target execution was involved. Two regressions fail against unchanged frozen ae7: hardlink exclusion and an owned file replacement after the last descriptor snapshot. They pass with the fix, including ordinary workflow neighbors, marker absence from capture/preview, visible coverage gaps and retained installation holds.

The reader now requires regular, single-link named/opened/final snapshots, consistent device/inode, size and timestamps, with canonical path checks before handoff. Reads use bounded chunks and cancellation checks. This does not claim an OS sandbox or an atomic filesystem snapshot.

Focused scanner tests passed **40/40**; the related context, Git-proof, inert archive, selection and CLI/MCP surface set passed **92/92**, with zero skips. The first focused attempt retained one failed test-injection setup: a noncanonical fixture path prevented the intended swap. Canonicalizing that owned test path fixed the injection without changing the implementation. [Aggregate](aggregate.json) preserves this attempt and the expected old-runtime regression failures.

The new runtime is `82464ff1a24b7bdb7765fbe8f1de685ccbb32077703d76379a9c11998b187145`. Existing packed/platform/original-case/release-precheck/update-restoration evidence remains bound to its recorded **ae7** or older runtime; it is not automatically transferred. Independent code review and current-candidate release checks remain pending. No accuracy or maturity score changes are made.
