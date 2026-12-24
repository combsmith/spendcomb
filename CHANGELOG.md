# Changelog

All notable changes to **SpendComb** are documented in this file.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

_No unreleased changes yet._

## [0.1.0] - 2026-12-24

### Added
- Bootstrapped `combsmith/spendcomb` from `combsmith/repo-template` (`STACK=backend-python`).
- Seeded planning artifacts from `combsmith/incubator#230` (Discussion `#229`) into `_bmad-output/planning-artifacts/`.
- Configured PEP 639 `pyproject.toml`, hash-locked `requirements/*/requirements.txt`, two-job `#1392` `sonarcloud.yml`, `ci.yml` (`build-and-test`, `Secret scan (gitleaks)`, `coverage`, `python-matrix`, `minimal-deps-gate`), `apply-repo-settings.yml`, ADRs `0001–0004`, and hermetic org-compliance tests.
- Added initial `0.0.1` bootstrap package (`src/spendcomb`), `scripts/check_no_pii.py`, `scripts/pypi_onboard.py`, and `scripts/check_mutation_thresholds.py`.
- Implemented Ring 0 frozen `Decimal` engine, normalization, reconciliation, lifecycle/creep/statistical detectors, `state.yaml` store, and mutation CI (`mutmut`).
- Implemented Ring 1 stdlib adapters (`csv`, `ofx`, `plaid`, `simplefin`, `hledger`, `firefly`, `actual`), lossless atomic `[beancount]` adapter with rollback, `--write`-gated CLI, and read-only HTML report.
- Implemented Ring 2 native `[fava]` extension (`SpendCombExtension`, `SpendCombExtension.js` SPA module, CSRF/Origin/`flock`/read-only guards, refund set/clear controls).
- Implemented Ring 3 stdlib notifiers (`WebhookNotifier`, `HomeAssistantNotifier`), optional `[ml]` vectorized `scikit-learn`/`scipy` ECOD outlier detector (per-currency partitioned) + hash-locked `ci-ml` job, optional `[mcp]` server (`MCPServer` / `FastMCP` fallback), and Ring 4 portable `skills/spendcomb/SKILL.md`.
- Fixed `.github/workflows/publish.yml` to route `inputs.dry_run` via a `prepare` job output (`is_dry_run`).
