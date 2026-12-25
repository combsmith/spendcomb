# AGENTS.md — SpendComb Agent Guidelines & Development Standards

This repository follows the organization-wide development standards defined in
[`combsmith/.github/AGENTS.md`](https://github.com/combsmith/.github/blob/main/AGENTS.md).

Read that file before making changes that touch CI, agent configuration, repo
settings, or labels. `CLAUDE.md` and `GEMINI.md` are exactly `@AGENTS.md`, and
`.github/copilot-instructions.md` is the verbatim org pointer; add rules here or
in topic docs under `docs/`.

- Read [docs/developer-quick-reference.md](docs/developer-quick-reference.md) for module layout and lock regeneration.
- Read [docs/claude-code-settings.md](docs/claude-code-settings.md) before changing `.claude/settings.json`.
- Read [docs/mutation-triage.md](docs/mutation-triage.md) before triaging surviving mutants or changing thresholds.

## Overview & Architecture

**SpendComb** (`spendcomb`) is a local-first, ledger-agnostic subscription-creep,
price-hike, zombie-renewal, and transaction anomaly watchdog (`Python >= 3.11`,
sole core runtime dependency `PyYAML`). It graduated from
`combsmith/incubator#230` (Discussion `#229`); planning artifacts live in
`_bmad-output/planning-artifacts/` and ADRs live in `docs/adr/`.

Core invariants:
- **Software utility only:** Never present outputs as tax, accounting, legal, assurance, or financial advice.
- **Zero-PII mandate:** Public repository — 100% synthetic test fixtures only (`scripts/check_no_pii.py` enforces in CI).
- **Financial precision:** Use `decimal.Decimal` for all money calculations; always key groupings by `currency`.
- **Safe I/O & atomic writes:** Keep writes confined via `PinnedDir` (`O_NOFOLLOW` / `dir_fd`), bypass Beancount's 1s `mtime` pickle cache on post-write validation, and preserve `expected_refund` / `refund_due_by` when recording a `cancel` verdict.
- **Hash-locked CI:** Every workflow `pip install` uses `--require-hashes --only-binary :all:` against `requirements/*/requirements.txt`, followed by `pip install --no-deps --no-build-isolation -e .`.
- **SonarCloud isolation (`#1392`):** `sonarcloud.yml` generates `coverage.xml` in a secret-free job and uploads it as an artifact to the token-gated `SonarCloud` job.

## Local Development Commands

- Install (inside Python 3.12 virtualenv or `python:3.12-slim` container):
  `pip install --require-hashes --only-binary :all: -r requirements/ci/requirements.txt && pip install --no-deps --no-build-isolation -e .`
- Enable local PII & secret git hooks once per clone: `git config core.hooksPath .githooks`
- Lint & format check: `ruff check . && ruff format --check .`
- Typecheck: `mypy`
- PII guard: `python scripts/check_no_pii.py`
- Unit & compliance tests with coverage:
  `pytest --cov --cov-report=xml:coverage.xml --cov-report=term-missing --cov-fail-under=85`
- Minimal-runtime check:
  Install `requirements/minimal/requirements.txt` + `--no-deps --no-build-isolation .` in a clean venv and verify no extra runtime dependencies beyond `PyYAML`.
- Packaging dry run: `python scripts/pypi_onboard.py --dry-run`

## Required Environment Variables

- None for local tests or offline CLI usage (100% synthetic fixtures).
- Optional runtime tuning:
  - `SPENDCOMB_MAX_LINE_BYTES` (default `1048576` — 1 MiB CSV/NDJSON line cap)
  - `SPENDCOMB_MAX_DOCUMENT_BYTES` (default `134217728` — 128 MiB JSON/OFX/YAML cap)
  - `SPENDCOMB_MAX_ARCHIVE_BYTES` (default `268435456` — 256 MiB Actual `.zip` cap)
  - `SPENDCOMB_READ_ONLY` (`1` disables Fava write endpoints)
  - `SPENDCOMB_SANDBOX` (`1` uses deterministic synthetic data in `spendcomb-mcp`)
- CI secrets (`SONAR_TOKEN`, `APP_ID`/`APP_PRIVATE_KEY`, `GH_PAT_WORKFLOWS`, `GH_PAT_DON_PETRY`, `CLAUDE_CODE_OAUTH_TOKEN`) are org-level and inherited. Never commit credentials or session tokens.

## Security & Secrets

- **Confinement & atomic writes:** Route local reads/writes through `PinnedDir` (`O_NOFOLLOW` / `dir_fd`), enforce bounded byte caps on lines/documents/archives, and roll back `.bean` writes whenever uncached `beancount.loader._load` reports new errors.
- **Outbound HTTP & XML safety:** Validate every external URL with SSRF blocking, `resolve_pinned_address` DNS pinning, plaintext HTTP restricted to local addresses, and `ssl.TLSVersion.TLSv1_2` minimum. Reject DTD/ENTITY declarations in OFX/SGML inputs.
- **Mutation gates & web hardening:** Keep CLI and MCP strictly read-only unless `--write` / `--allow-write` is explicitly supplied; guard Fava POST handlers with `SPENDCOMB_READ_ONLY`, `fcntl.flock`, Origin/Referer/`Sec-Fetch-Site` checks, and a mode-`0600` CSRF token; keep `--html` strict-CSP (`default-src 'none'`) with zero `innerHTML`.
- **Zero-PII & secrets hygiene:** Never commit `.env` files, real ledgers, card numbers, merchant-statement dumps, API keys, or session tokens. `scripts/check_no_pii.py` and `gitleaks` gate every PR in CI.

## Testing Approach & Coverage

- Use `pytest` (no `unittest.TestCase` in new tests).
- Line/branch coverage threshold: **`>= 85%`** across `src/spendcomb` (enforced by CI `coverage` job).
- Hermetic compliance tests (`tests/test_agent_pointers.py`, `tests/test_nosonar_markers.py`, `tests/test_ci_compliance.py`, `tests/test_pinned_dependencies.py`, `tests/test_packaging.py`, `tests/test_no_pii.py`) run offline with zero network calls.
- Inline Sonar suppressions must open their comment as `# NOSONAR(S1234) <reason>` with a bare rule ID.
