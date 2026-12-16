# Owned evaluator process-group follow-up

After an owned worker closes, the evaluator probes its group. A still-live group receives SIGKILL before the existing bounded disappearance check; an already-gone group is not signaled again. Unknown kill or teardown status invalidates the case and preserves remaining evidence.

The new inert regression covers a normally exiting worker with a same-group descendant using ignored stdio. It checks the explicit group kill and either confirmed disappearance or an honest fatal-unknown terminal with no live descendant. The distinct inherited-pipe timeout regression remains. Focused tests passed 23/23 with zero skips; lint and diff checks passed.

This changes generic evaluation infrastructure only. Product runtime remains db7. Earlier 72fa code/checkpoint evidence is retained; no original source, labels or original-case SDK execution occurred. These engineering fixtures provide no accuracy, score, publication or OS-sandbox claim.
