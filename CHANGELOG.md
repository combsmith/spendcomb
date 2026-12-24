# Changelog

All notable changes to **SpendComb** are documented in this file.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Bootstrapped `combsmith/spendcomb` from `combsmith/repo-template` (`STACK=backend-python`).
- Seeded planning artifacts from `combsmith/incubator#230` (Discussion `#229`) into `_bmad-output/planning-artifacts/`.
- Configured PEP 639 `pyproject.toml`, hash-locked `requirements/*/requirements.txt`, two-job `#1392` `sonarcloud.yml`, `ci.yml` (`build-and-test`, `Secret scan (gitleaks)`, `coverage`, `python-matrix`, `minimal-deps-gate`), `apply-repo-settings.yml`, ADRs `0001–0004`, and hermetic org-compliance tests.
- Added initial `0.0.1` bootstrap package (`src/spendcomb`), `scripts/check_no_pii.py`, `scripts/pypi_onboard.py`, and `scripts/check_mutation_thresholds.py`.
