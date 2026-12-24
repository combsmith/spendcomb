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

- Core financial math modules (`models`, `normalize`, `state`, `detectors.*`) target `>= 80%` killed mutants once Phase 1 lands.
- Property-based Beancount fuzz tests use a dedicated Hypothesis `"mutmut"` profile (`max_examples=20`) so mutation runs stay well inside CI timeout limits.
- Record equivalent mutant IDs with justification here before adjusting per-module gates.
