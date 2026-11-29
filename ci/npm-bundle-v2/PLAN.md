# Bundle ranges and CLI increment

Baseline b626315 preserves the completed v1 pilot and its frozen contracts.
Work happens on feat/npm-bundle-cli-ranges in a separate local worktree.

Implement the main `pkgxray bundle prepare|verify|install|build` route, help and
shared argument handling while retaining the existing standalone command.
Validate npm semver declarations against the exact existing locked version and
nearest locked dependency location. Never resolve a new version or change URLs,
bytes, receipts, policy, signing authority, script controls or protected build.
Use the unmodified npm-shipped node-semver 7.8.5 parser with ISC license and a
file-digest provenance inventory; no runtime installation or network is needed.

The 25 added cases are frozen in matrix-v2.json before implementation. Run the
same local inert fixture cases on the baseline and candidate, recording unsupported
baseline setup explicitly. Preserve and rerun all 59 v1 cases. Add strict range,
prerelease, nearest-version, malformed/source and CLI regression checks. Final
candidate acceptance must run three times without skipped cases. Jev stays off
for the new suite; the existing mode-parity cases remain in the v1 regression.

Peers, workspaces, optional/platform-specific dependencies, tags and aliases
remain unsupported. Signing UX and broader model-utility evaluation are later work.
No push, publication or deployment.
