# Evidence

Zero-PII validation artifacts proving SpendComb's four POC graduation gates before
releasing `v0.1.0` to PyPI:

1. Minimal-dependency (`PyYAML` only) `python:3.12-slim` container install & `--html` scan.
2. Cross-adapter equivalence (`CSV`, `Beancount`, `Firefly III` JSON synthetic fixtures).
3. Hypothesis round-trip & sub-second uncached rollback property tests on `.bean` edits.
4. Anonymized precision/recall summary from private multi-year ledger replay (`>= 90%` recall, `< 3%` monthly FPR after 1 baseline review).

No personal names, account numbers, merchants, or ledger excerpts are ever stored here.
