# Developer Quick Reference

## Repository Layout

- `src/spendcomb/` — package source (`src/` layout; `py.typed` marker included).
- `tests/` — `pytest` unit, security, org-compliance, and optional `tests/browser/` Playwright 3-engine smoke suites.
- `scripts/` — `check_no_pii.py`, `pypi_onboard.py`, `check_mutation_thresholds.py`, `pip-audit-requirements.txt`.
- `requirements/` — hash-locked `requirements/<profile>/requirements.txt` files for CI, ML, browser smoke, minimal gate, build, mutation, and Copilot.
- `docs/adr/` — Architecture Decision Records (`0001`–`0004`).
- `_bmad-output/` — graduated planning artifacts and POC evidence.

## Common Commands (Python 3.12)

```bash
git config core.hooksPath .githooks
pip install --require-hashes --only-binary :all: -r requirements/ci/requirements.txt
pip install --no-deps --no-build-isolation -e .
ruff check .
ruff format --check .
mypy
python scripts/check_no_pii.py
pytest --cov --cov-report=xml:coverage.xml --cov-report=term-missing --cov-fail-under=85
python scripts/pypi_onboard.py --dry-run

# Optional 3-engine Playwright browser smoke suite (skipped automatically when playwright is absent)
pip install --require-hashes --only-binary :all: -r requirements/browser/requirements.txt
python -m playwright install --with-deps chromium firefox webkit
pytest -q tests/browser
```

## Regenerating Hash Locks

Use `uv pip compile --generate-hashes --no-annotate` against the default PyPI index only; see `requirements/README.md` for the exact command per lockfile. Verify with `pytest tests/test_pinned_dependencies.py`.
