# ADR 0004: SSRF, XXE, Path-Confinement, and Zero-PII Guardrails

## Status
Accepted

## Context
SpendComb ingests untrusted bank exports, XML/OFX documents, SQLite backup archives, remote HTTPS APIs (`SimpleFIN`, `Firefly III`), and CLI paths that may be supplied by automated agents.

## Decision
- Route bounded file reads and atomic writes through `PinnedDir` (`dir_fd` + `O_NOFOLLOW`), rejecting `..` traversal, symlinks, and oversized payloads.
- Reject `<!DOCTYPE` and `<!ENTITY` declarations before OFX XML parsing, and scan OFX v1 SGML in linear time.
- Stream-extract only `db.sqlite` from Actual `.zip` archives with Zip-Slip checks, and open SQLite read-only (`?mode=ro`) with `PRAGMA trusted_schema = OFF` and `PRAGMA query_only = ON`.
- Strip URL credentials into `Authorization` headers, enforce `ip_obj.is_global` (blocking RFC1918, loopback, link-local, and CGNAT `100.64.0.0/10`), block mutating redirects, and gate repo commits on `scripts/check_no_pii.py`.
- Pass external CLI arguments with `--file=<resolved>` and explicit traversal checks.

## Consequences
- Clear defense-in-depth aligned with SonarCloud `S8705`/`S8707`, CodeQL, AgentShield, and gitleaks gates.
