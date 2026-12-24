# ADR-0004: SSRF, XXE, Bounded-Input, & Zero-PII Guardrails

- **Status:** Accepted (`2026-12-23`)

## Context

SpendComb reads untrusted exports (`CSV`, `OFX`, `YAML`, Actual `.zip`/`db.sqlite`), talks to optional self-hosted/bridge APIs (`SimpleFIN`, `Firefly III`, webhooks, Home Assistant), and lives in a public repository.

## Decision

- Enforce env-configurable byte limits before allocating lines, documents, YAML trees, or `.zip` entries (`SPENDCOMB_MAX_LINE_BYTES`, `SPENDCOMB_MAX_DOCUMENT_BYTES`, `SPENDCOMB_MAX_ARCHIVE_BYTES`).
- Extract `user:pass@` from SimpleFIN Access URLs into `Authorization: Basic` headers in memory and redact URLs from all logs/errors.
- Route remote HTTP calls through a custom `OpenerDirector` that rejects redirects on `POST`/`PUT` and validates resolved IPs (blocking loopback, RFC1918, link-local, unspecified, multicast, and IPv4-mapped IPv6 addresses) unless `allow_local_targets: true` is configured for that endpoint.
- Open Actual `db.sqlite` via `mode=ro&immutable=1` with `PRAGMA trusted_schema = OFF; PRAGMA query_only = ON;` and stream-extract only `db.sqlite` with Zip-Slip guards.
- Decode OFX bytes under size caps and reject `<!\s*(?:DOCTYPE|ENTITY)\b` case-insensitively before XML parsing.
- Enforce `scripts/check_no_pii.py` in CI with hex-boundary exclusions so SHA-256 lockfile hashes do not false-trigger Luhn checks.

## Consequences

Hardens all local and optional network surfaces against DoS, SSRF, XXE, Zip Slip, SQLite schema abuse, and accidental secret/PII commits.
