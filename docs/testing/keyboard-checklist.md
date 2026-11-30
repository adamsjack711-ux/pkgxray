# Website scanner keyboard checklist

Recorded 2026-11-30 UTC on macOS 27.2, Codex desktop 26.1117.41037's in-app
browser. The embedded engine version is not exposed by this test interface.
This is a bounded usability check, **not an accessibility-conformance claim**.
No screen reader was used; live-region markup and visible text were checked.

## Repeatable checks

Start a local server from the repository root:

```bash
python3 -m http.server 8814 --bind 127.0.0.1
```

Use `http://127.0.0.1:8814/website/` for the full page. Reload after changes.
Use Tab/Shift+Tab for navigation, Enter for links/submit, and Space for buttons.
Do not install or execute package contents.

| Check | Steps and expected result | Recorded result |
| --- | --- | --- |
| Skip link and order | Tab from a fresh page, Enter “Skip to content”; continue through Pause animation, hero links, reference field, Scan source and examples. | Passed in the browser; reference and examples are reachable. |
| Example selection | Focus React and press Space. | Input becomes `npm:react`, receives focus, and the status explains that scanning is a separate action. |
| Start | Enter `npm:typescript@5.7.2`, Tab to Scan source and press Enter. | Cancel receives focus; form has `aria-busy="true"`; other scan controls are disabled. |
| Cancel | In the inert fixture below, start and press Space on Cancel. | Worker terminated; no verdict; status says cancelled; Scan source receives focus and controls are restored. |
| Complete | Let the real TypeScript scan finish. | REVIEW and coverage rendered; status says complete; focus returned from Cancel to Scan source. |
| Errors/deadlines | Run UI tests below. | Worker termination, restored controls and no stale report/download are checked. |
| Preserve navigation | Move focus elsewhere while a scan is running, then complete/fail it. | Automated check confirms completion does not steal that focus. |
| Result announcement | Inspect `#cold-scan-status` through starting, progress and completion. | Visible status changed; `role="status"` and `aria-live="polite"` are present. Spoken output still needs a screen-reader session. |
| Copy controls | Focus Copy first scan command and press Space; inspect feedback and clipboard. | Keyboard activation and “Command copied” feedback observed. Automation clipboard readback did not match, so native clipboard transfer is **not verified** by this browser run. Success and denied-clipboard fallback pass deterministic tests. |
| Reduced motion | Run the hero tests with a simulated reduced-motion preference. | Fixed-frame pause and pointer suppression pass automated tests. An OS-preference browser check remains a human follow-up. |
| Visible focus | Inspect focus outlines at each step. | `:focus-visible` rules exist; visual contrast and assistive-technology behavior were not measured. |

## Inert cancellation fixture

Open `http://127.0.0.1:8814/test/fixtures/scanner-keyboard.html`. It imports the
production UI with a deliberately waiting Worker stub. It never downloads or
analyzes a package and never produces a security verdict.

1. Tab to the input and type any label.
2. Tab to Scan source, then Enter.
3. Verify focus is on Cancel; press Space.
4. Expect `Scan cancelled. No security verdict was issued.`, enabled controls,
   hidden Cancel, `aria-busy="false"`, and focus on Scan source.

This avoids relying on a real network scan being slow enough to cancel.

## Confirmed defect and fix

Before the fix, submitting the full scanner disabled the focused Scan source
button and left `document.activeElement` on the page body while Cancel was
visible. The user lost a visible focused control at the start of an asynchronous
operation.

The fix focuses Cancel after entering the busy state. Stop/completion returns
focus to Scan source only when Cancel still has focus, preserving navigation
elsewhere. Browser verification of the inert cancellation path observed the
worker termination flag, cancellation text, non-busy form and focused start
button. Other scan behavior is unchanged.

```bash
node --test website/test/scanner-ui.test.mjs website/check-home.mjs
```

Retest clipboard transfer, spoken announcements and OS reduced motion in a real
human browser/screen-reader session; record browser and assistive-tool versions.
Keep any confirmed new defect separately scoped with steps and expected behavior.
