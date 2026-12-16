# Rust model-root import alias fix

The bounded import resolver conservatively rejects aliases named bool or proc_macro, alongside its existing std guard. An owned type imported as bool can no longer bypass dormant-helper move validation through primitive Copy handling. A std module cannot masquerade as the special procedural-macro root. Actual primitive bool remains Copy; ordinary owned aliases retain their move checks.

Both inert regression probes failed before their fixes. Final focused tests passed41/41 across four files with zero skips; lint and diff checks passed. An intermediate inert neighbor setup-order failure and all other runs remain privately retained. Resource caps and authority rules are unchanged.

This changes runtime BUILD and needs fresh artifact/platform checks. No original source, labels or reserved controls were read; no original SDK replay, package build, target/compiler execution or live Jev occurred. This engineering check supplies no new empirical case, accuracy, score or release claim.
