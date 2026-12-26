# Changelog

All notable changes to **SpendComb** are documented in this file.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security
- Achieved Zero-PII protection parity with `google-app-scripts` (`scripts/check_no_pii.py` base + custom rules, `--staged`/`--commit-msg-file`/`--commits`/`--tree`/`--redact`, `.githooks/{pre-commit,commit-msg,pre-push}`, `.pre-commit-config.yaml`, `.gitleaks.toml`, L2 `.gitignore`, and step-scoped CI commit-range scanning).

### Changed
- Added org idea-to-initiative workflow stubs, research sources, cron offsets, and compliance guards (`#16`), and adopted the `ci.yml` fleet monitor updates (`#13`).
- Hardened CSV parsing (`#36`) to infer slash date order (`DD/MM/YYYY` vs `MM/DD/YYYY`) and decimal separators (`.` vs `,`) across the whole file, accept optional `date_format` and `decimal_separator` kwargs on `load_csv_transactions` and `CsvAdapter`, and fail closed with `ConfigurationError` (naming column, line number, offending value, and remediation) on ambiguous or conflicting dates/decimals. Fallback `tx_id` hashes stay unchanged for rows that already parsed accurately; rows previously misread (e.g. EU decimals) now produce corrected IDs.
- Added typed `CsvProfile` definitions (`csv_profiles:` in YAML), five built-in bank presets (`chase`, `amex`, `capital-one`, `ing-de`, `sparkasse-camt`), `--csv-preset <name|auto>` across scan commands, strict encoding + `SPENDCOMB_MAX_LINE_BYTES` enforcement on CSV reads, zero-filled debit/credit handling (rejecting non-zero values in both columns), pure sign-inversion stderr warnings, and timed per-preset HTML report checks in `minimal-deps-gate` (`#37`).
- Added `--csv-rules <path>` (`spendcomb.adapters.hledger_rules`) supporting a safe, fail-closed 6-directive subset of hledger `.csv.rules` files (`skip`, `fields`, `date-format`, `decimal-mark`, `separator`, `currency` as 3-letter ISO codes) with `YYYY.MM.DD` default date support, zero subprocess/include execution, and `--csv-preset` mutual exclusivity across scan and `verdict set` commands (`#38`, closes `#35`).
- Recorded `spendcomb_status: "reviewed"` and header provenance metadata (`spendcomb_tagged: "anomaly"`, `spendcomb_flagged: "true"`) in `BeancountAdapter.apply_verdict()`, clearing stale SpendComb-owned `#anomaly` tags (including legacy v0.1.0 `spendcomb_verdict: "fraud"` entries) while preserving user-written `#anomaly` tags and `!` flags, keeping SpendComb-flagged entries loaded as `posted` for duplicate detection, and documenting the policy in `docs/adr/0005-beancount-flagging-and-review-status.md` (`#41`).
- Split Beancount subscription files into generated `spendcomb-detected.bean` (overwritten with a warning header; refuses `subscriptions.bean`) and user-owned `subscriptions.bean` via new `spendcomb.adapters.beancount_subscriptions` (`parse_subscriptions_bean`, `load_user_subscription_directives`, `format_subscription_directive`) with per-field presence tracking, read-only `custom "subscription"` support, exact `Decimal` trailing-zero round-tripping, fail-closed `ConfigurationError` diagnostics with `file:line`, and `docs/adr/0006-beancount-two-file-subscriptions.md` (`#42`).
- Added lossless, rollback-safe in-place editing and append operations for `subscriptions.bean` (`apply_subscription_directive_edit`, `append_subscription_directive_text`, `BeancountAdapter.edit_subscriptions_bean`, `BeancountAdapter.append_subscription_bean`), preserving unrelated bytes, line endings, missing trailing newlines, and trailing `;` comments while refusing multiline headers and read-only `custom "subscription"` directives (`#43`).
- Merged user-owned `subscriptions.bean` rules with `state.yaml` read-only in memory across CLI, Fava, and MCP Beancount scans (`merge_subscription_rules` in `state.py`), preserving per-field presence, allowing numerically equal decimals (`14.99` vs `14.990`), and raising `SubscriptionConflictError` naming the slug, field, and both relative file locations on conflicts (`#44`).
- Routed `cancel` verdicts and `refund set`/`clear` mutations directly to `subscriptions.bean` via shared lock-ordered coordinator `spendcomb.beancount_mutations` across CLI (`--target` added to `refund set`/`clear`), Fava (verdict & refund POST + Clear button re-enabled when `write_beancount` is true), and MCP (`record_verdict`), committing transaction annotations and subscription edits atomically with full `.bean` + `state.yaml` rollback (`#45`).
- Added 2-load, rollback-safe batch anomaly writer (`BatchAnnotateResult`, `BeancountAdapter.annotate_findings_batch()`) writing `spendcomb_status: "flagged"`, `anomaly_rule`, `anomaly_detail`, optional finite `anomaly_score`, and opt-in `flag_transactions: true` provenance (`#anomaly`, `!`, `spendcomb_tagged`, `spendcomb_flagged`), skipping reviewed/verdicted/multiline/outside-root directives (`#46`).
- Added `spendcomb scan --annotate-ledger [--write]` (dry-run in 1 load, atomic write in 2 loads with stderr summary preserving `--json` stdout), post-commit `bc-<hash>` verdict ID remapping in `state.yaml`, and fixed-seed 50,000-posting benchmark `scripts/benchmark_annotate.py` (`#47`, closes `#39`).
- Added multi-source merge-then-reconcile (`CollapsedRow`, `OverlapReport`, linear-time `collapse_cross_source_overlaps()` in `normalize.py`, and `load_sources()` in `adapters/__init__.py`) across `scan`, `subscriptions`, `anomalies`, and `verify-refunds` via multiple positional targets, repeatable `--source`, and order-paired `--source-format`, preserving intra-source duplicates, honoring Plaid `removed` IDs and explicit `pending_tx_id` links, disambiguating colliding cross-source `tx_id`s, redacting URL credentials, and printing a 1-line overlap summary to `stderr` (`#33`).

### Fixed
- Unified multi-file atomic Beancount commit/rollback (`BeancountAdapter._commit_bean_edits`, deleting newly created targets on rollback, validating unincluded edited files via `beancount.parser.parser.parse_file`, and routing `write_subscriptions_bean()` through it) and switched Beancount header line indexing to LF-only splitting (`_split_lf_keepends`) so Unicode line breaks (`U+2028`) inside comments never shift target line numbers (`#40`).
- Hardened PII scanner, pre-push/pre-commit hooks, `.gitleaks.toml` allowlist scoping (`condition = "AND"`), and CI commit-range verification (`#50`).
- Corrected `mutmut` 3.8.1 exit-code classification in `scripts/check_mutation_thresholds.py` (`{1,3}` killed, `{36,-24,24,152,255}` timeout, `{0}` survived, `{5,33}` no-tests, other/unrun excluded from denominator).
- Wired `scripts/pypi_onboard.py --dry-run` (with optional `--check-pypi`) and `importlib.util.find_spec`-based build tool checks.
- Raised `[build-system] requires` to `setuptools>=77.0`, added `models.py`/`engine.py` to `[tool.mutmut] only_mutate`, added `merge_group:` trigger and retry `exit 1` in `.github/workflows/ci.yml`, added job timeouts and stdin tag parsing in `.github/workflows/publish.yml`, and tightened CI compliance/packaging/pinned-dependency tests.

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

[Unreleased]: https://github.com/combsmith/spendcomb/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/combsmith/spendcomb/releases/tag/v0.1.0
