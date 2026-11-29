# Get the first ten users

Lead with **a pre-install firewall for AI coding agents**. Show a real BLOCK,
explain the scope of a SAFE, and make connecting the no-key MCP endpoint the
first action. Finish the [launch gates](../STATUS.md#open-launch-gates) before
posting an announcement. Jev is an optional integration, not the pitch.

## This week

1. Fix first-run explanations, publish the current receipts and the complete
   [100-package split](first-run.md), and finish the 1.4.0 GitHub release.
2. Recruit 5–10 people who actually install npm packages through agents. Watch
   a 15-minute session: connect MCP, scan a package they use, investigate a
   REVIEW, and inspect the inert BLOCK fixture. Do not explain the UI first.
3. Record the issue, task, time to first result, misunderstood wording and
   whether they would keep it enabled. Use the [feedback form](../.github/ISSUE_TEMPLATE/usability.yml).
   Agent-run tests do not satisfy this gate.

## Distribution after the gate

Submit the same factual description and public MCP URL to Smithery, Glama,
PulseMCP and mcp.so. The official MCP Registry already has a descriptor; verify
its current entry separately. Record each submission URL, date, status and
review requirements. Do not call a pending submission a listing.

Use this description:

> pkgxray checks packages before AI coding agents install them and returns cited
> SAFE, REVIEW or BLOCK findings. Connect the public MCP endpoint without an API
> key for bounded snippet and npm metadata/advisory checks. Use the local guard
> for full archive scans and checked-archive install enforcement.

Prepare Claude Code and Cursor listing submissions using their current rules.
The existing [agent guide](integrations/coding-agents.md) covers direct setup;
a directory listing is not a prerequisite for connecting.

## Show the behavior

Record a 30-second demo using the inert credential-theft fixture: an install
attempt, the actual BLOCK and citations, then no installation. Label it synthetic.
Do not imply that merely connecting hosted MCP intercepts every install.
Do not reuse historical malware as a BLOCK demo: the recorded external run
produced seven REVIEW holds and zero BLOCKs, with one extraction refusal.

After human feedback, post a short Show HN and r/node or r/ClaudeAI demonstration
that follows each community’s rules. No posts or outreach have been sent in this
implementation pass. Only publish incident commentary after checking the exact
artifact; include version, hashes, findings, coverage and misses. If the result
is weak, do not market it as a catch.

Package the existing reusable CI check for GitHub Actions Marketplace after
validating the action interface and Marketplace requirements. Until published,
call it a reusable workflow, not a Marketplace listing.

## Measure usage honestly

Primary: weekly active MCP installations; secondary: repeat use and time to
resolve a REVIEW. Do not count a client product name as a unique installation.
Before adding identifiers, document consent, rotation, retention and opt-out;
aggregate without storing source, package names, API keys or raw IPs.

npm public download totals include automation and cannot identify our own CI.
The reusable audit workflow now uses the matching local checkout in this
repository’s CI. The new Action also uses its bundled scanner. Track unavoidable CI downloads separately and
label any subtraction as an estimate. Stars are context, not adoption.

Keep existing worktrees with unmerged or uncommitted work. Audit their status
before archiving; folder count is not a reason to delete work.
