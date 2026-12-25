# Mutation Testing & Triage

SpendComb adopts `mutmut==3.8.1` (pinned identically to `combsmith/empower-personal-dashboard`)
starting in Phase 1 once Ring 0 core modules land.

## Running Locally

```bash
pip install --require-hashes --only-binary :all: -r requirements/mutation/requirements.txt
pip install --no-deps --no-build-isolation -e .
mutmut run "spendcomb.*"
python scripts/check_mutation_thresholds.py --mutants-dir mutants --report-only
```

## Threshold & Hypothesis Strategy

- Core financial math modules (`models`, `engine`, `normalize`, `state`, `detectors.*`) run under an enforced CI gate of `>= 75%` killed mutants (targeting `>= 80%` as Ring 0 regression tests expand; `scripts/check_mutation_thresholds.py` defaults to `--min-kill-rate 80.0` unless overridden).
- Property-based Beancount fuzz tests use a dedicated Hypothesis `"mutmut"` profile (`max_examples=20`) so mutation runs stay well inside CI timeout limits.
- Record equivalent mutant IDs with justification here before adjusting per-module gates.
