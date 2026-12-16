# Original Cargo archive availability follow-up

One new malicious-archive candidate was selected and frozen before acquisition.
Primary metadata supplies an exact original archive SHA-256 and a separate
indicated source-file SHA-256. These are different evidence scopes; the source
hash was not used as an archive pin. Identities and primary evidence remain in
the private selection receipt.

The fixed static archive endpoint returned HTTP 404. The second permitted route
returned a redirect. A separate metadata-only check established that the
redirect points to the same already unavailable static endpoint. No archive was
obtained, extracted, scanned or sent to Jev. The case remains **not run**; it is
neither a scanner error nor an observed detection or false negative.

This is one additional selection, separate from the seven Cargo selections in
the [original baseline](../labelled-source-baseline-2026-11-30/README.md). It does
not amend their receipts or establish independence from their incident families.
No alternative current artifact or reconstructed source was substituted.

The adjacent aggregate retains the private selection and availability-receipt
hashes. Candidate metadata has been seen, but source bodies remain unseen. No
detector result exists, so no runtime build is attributed to this availability
check. Current engineering scores are unchanged; consult the
[current score pointer](../current-maturity.json).
