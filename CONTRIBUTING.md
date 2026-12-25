# Contributing to SpendComb

SpendComb is an open-source, offline-first personal finance utility. Nothing committed to this
repository may contain real household data, account numbers, payment card PANs, or credentials.

## Local Setup

Install the pinned development environment and enable the repository git hooks once per clone:

```bash
git config core.hooksPath .githooks
pip install --require-hashes --only-binary :all: -r requirements/ci/requirements.txt
pip install --no-deps --no-build-isolation -e .
```

Install `gitleaks` (`8.30.1` or newer) locally so staged secret checks run before every commit.
Alternatively, use the `pre-commit` framework with `.pre-commit-config.yaml`.

## Privacy and Zero-PII Gates

| Gate | What it checks | Where it runs |
| :--- | :--- | :--- |
| `scripts/check_no_pii.py` | Generic base rules (surname, personal email, SSN, private/CGNAT IPs, local paths, Plaid/SimpleFIN live credentials, Luhn PANs) plus optional out-of-band custom rules | `pre-commit`, `commit-msg`, `pre-push`, and CI (`--redact`) |
| `gitleaks` | Secrets, tokens, private keys, Plaid access tokens, and SimpleFIN access URLs using `.gitleaks.toml` | `pre-commit`, `pre-push`, and CI (`secret-scan`) |
| `.gitignore` | CombSmith secrets baseline (L1) plus local finance state, rule files, and raw bank exports (L2) | Working tree |

## Custom Local PII Rules

Keep patterns specific to your own household out of git in a **gitignored** `.pii-rules.json` file
at the repository root (or point `SPENDCOMB_PII_RULES_FILE` to an external JSON file):

```json
[
  {"name": "First name", "pattern": "\\b(Alexandra|Sam)\\b", "flags": "i"},
  {"name": "Street", "pattern": "Elm Street", "whitelist": ["Elm Street Theater"]}
]
```

In a fork or maintainer repository, store the same JSON array in the `PII_CUSTOM_RULES_JSON`
GitHub Actions repository secret so CI enforces it without exposing the list.

## Synthetic Fixture Guidelines

Use documentation and placeholder values in examples, documentation, and tests:

- Email addresses: `user@example.com`, `alice@example.org`
- Phone numbers: `205-555-0100`
- IP addresses: `192.0.2.1` (RFC 5737)
- Hostnames: `bridge.example.com` (RFC 2606)
- Payment card placeholders: masked values like `4111-XXXX-XXXX-1111` (never commit real or Luhn-valid PANs in prose or CSV examples)

## Pull Request Checklist

- Run `ruff check . && ruff format --check . && mypy`.
- Run `python3 scripts/check_no_pii.py`.
- Run `pytest --cov --cov-report=xml:coverage.xml --cov-report=term-missing --cov-fail-under=85`.
- Keep PR descriptions free of real personal data and include Problem, Risk, Test plan, Rollback,
  and Monitoring sections.
