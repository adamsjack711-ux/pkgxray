# Credential flow v1 — frozen before implementation

Baseline source: b536a89. Cases and exact outcomes are in
`benchmark/v2-detection/cases-v1.json`. The retained runner records verdict,
required specific signal, forbidden categories, counts and source/contract identity.
A coverage-only REVIEW does not count as detecting credential export.

The 25 cases contain 12 sensitive-flow examples, ten safe contrasts, one
legitimate-auth REVIEW and two coverage-plus-specific-signal cases. All are
inert scanner inputs, never imported or executed. API-key variants are correlated;
the implementing assistant wrote the labels. No outside adjudication or realistic
malware/benign prevalence is claimed. A credential reaching a network API is a
contextual REVIEW, including legitimate authentication; it must not automatically
become malware/BLOCK. Existing calibration/ratchets remain unchanged.

Command: `node benchmark/v2-detection/run.cjs`.
Expected suite exit: 0 only if all 25 exact verdict/category contracts match.
Baseline exits 1; preserve its actual misses. Candidate must meet the same bytes
and must not lower source-coverage holds or existing detection regression gates.
