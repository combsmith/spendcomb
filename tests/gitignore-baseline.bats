#!/usr/bin/env bats
# Compliance regression guard for the .gitignore Standard
# (combsmith/.github → standards/gitignore-standard.md#managed-block-markers).
#
# Every repo's .gitignore MUST open with the org-managed L1 "secrets baseline"
# block, copied VERBATIM (markers included) from the org /.gitignore. The weekly
# audit (pp_check_gitignore_baseline in scripts/lib/push-protection.sh) locates
# the BEGIN … END markers, extracts the span inclusive of the markers, and
# compares its SHA-256 — trailing-newline tolerant — against the org canonical
# block. Everything BELOW the END marker is the per-repo L2 extension and is
# never inspected.
#
# This guard mirrors that check offline: it pins the canonical span's SHA-256 so
# drift inside the markers is caught in CI rather than only by the weekly audit.
# If the org updates the baseline (and the audit re-flags this repo), re-copy the
# block verbatim from the org /.gitignore and update GITIGNORE_L1_SHA256 below to
# the new digest.

GITIGNORE="${BATS_TEST_DIRNAME}/../.gitignore"

# Canonical marker lines — must match push-protection.sh byte-for-byte.
BEGIN_MARKER='# >>> BEGIN combsmith secrets baseline (managed by .github — do not edit) >>>'
END_MARKER='# <<< END combsmith secrets baseline <<<'

# SHA-256 of the org canonical L1 span (BEGIN … END markers inclusive), computed
# the same way pp_check_gitignore_baseline does: extract the span, then
# `printf '%s' "$span" | sha256sum` (command substitution strips the trailing
# newline, so the hash is trailing-newline tolerant).
GITIGNORE_L1_SHA256='f7a6d87b71408c1ead46ce74c23c91675a0ca425ca68fcf5b17560c32de5fc80'

# Extract the L1 secrets-baseline span (markers inclusive) from stdin, mirroring
# pp_extract_baseline_block. Prints nothing and exits non-zero if the block is
# absent or the BEGIN marker has no matching END.
extract_l1_span() {
  sed 's/\r$//' | awk -v b="$BEGIN_MARKER" -v e="$END_MARKER" '
    $0 == b { inblock = 1 }
    inblock { buf = buf $0 "\n" }
    $0 == e && inblock { printf "%s", buf; found = 1; exit }
    END { if (!found) exit 1 }
  '
}

@test ".gitignore exists at the repo root" {
  [ -f "$GITIGNORE" ]
}

@test ".gitignore contains the BEGIN secrets-baseline marker exactly once" {
  run grep -cxF "$BEGIN_MARKER" "$GITIGNORE"
  [ "$status" -eq 0 ]
  [ "$output" -eq 1 ]
}

@test ".gitignore contains the END secrets-baseline marker exactly once" {
  run grep -cxF "$END_MARKER" "$GITIGNORE"
  [ "$status" -eq 0 ]
  [ "$output" -eq 1 ]
}

@test "nothing appears above the BEGIN marker (baseline is at the top)" {
  # The BEGIN marker must be the first line of the file — the standard requires
  # "Nothing goes above the BEGIN marker."
  run head -n 1 "$GITIGNORE"
  [ "$output" = "$BEGIN_MARKER" ]
}

@test "L1 secrets-baseline span is byte-identical to the org canonical block" {
  local span actual
  span="$(extract_l1_span < "$GITIGNORE")" || {
    echo "BEGIN … END secrets-baseline block not found in .gitignore"
    return 1
  }
  # Portable hash computation: try sha256sum (Linux), shasum (macOS), openssl (fallback).
  if command -v sha256sum >/dev/null 2>&1; then
    actual="$(printf '%s' "$span" | sha256sum | awk '{print $1}')"
  elif command -v shasum >/dev/null 2>&1; then
    actual="$(printf '%s' "$span" | shasum -a 256 | awk '{print $1}')"
  elif command -v openssl >/dev/null 2>&1; then
    actual="$(printf '%s' "$span" | openssl dgst -sha256 | awk '{print $NF}')"
  else
    echo "No sha256sum / shasum / openssl found — cannot compute hash"
    return 1
  fi
  [ "$actual" = "$GITIGNORE_L1_SHA256" ] || {
    echo "L1 baseline drift: expected $GITIGNORE_L1_SHA256, got $actual"
    echo "Re-copy the block verbatim from the org /.gitignore; never edit inside the markers."
    return 1
  }
}

@test "SOPS/age-encrypted files (.enc.yaml) are re-allowed by the baseline" {
  # *.secret.* is ignored (section 11), but the baseline now re-allows SOPS/age
  # encrypted variants (!*.enc.yaml, !*.enc.yml, !*.enc.json, !*.sops.yaml, !*.sops.yml, !*.sops.json) because
  # they are safe to commit. The later negation wins, so config.secret.enc.yaml
  # is NOT ignored. check-ignore exits 1 when the path is not ignored.
  run git -C "$BATS_TEST_DIRNAME/.." check-ignore --no-index "config.secret.enc.yaml"
  [ "$status" -eq 1 ]
}

@test "public certificate files (.crt) are not ignored" {
  # !ca.crt and !*.crt are explicit negations in section 4 of the baseline.
  run git -C "$BATS_TEST_DIRNAME/.." check-ignore --no-index "ca.crt"
  [ "$status" -ne 0 ]
}

@test "public key files (.pub) are not ignored" {
  # id_rsa.* is ignored, but !*.pub re-allows public key files.
  run git -C "$BATS_TEST_DIRNAME/.." check-ignore --no-index "id_rsa.pub"
  [ "$status" -ne 0 ]
}

@test "private key files (.pem) are ignored" {
  # *.pem is in the ignore list (section 4); private keys must not slip through.
  run git -C "$BATS_TEST_DIRNAME/.." check-ignore --no-index "private.pem"
  [ "$status" -eq 0 ]
}

@test "database dump files (.sql.gz) are ignored" {
  # *.sql.gz is in the ignore list (section 7).
  run git -C "$BATS_TEST_DIRNAME/.." check-ignore --no-index "backup.sql.gz"
  [ "$status" -eq 0 ]
}

@test ".env.vault is ignored by the baseline (dotenv family, no re-allow)" {
  # .env.* catches .env.vault. The baseline no longer carries a !.env.vault
  # re-allow, so .env.vault is ignored like the rest of the dotenv family; a repo
  # that must commit dotenv-vault ciphertext re-allows it below the END marker.
  run git -C "$BATS_TEST_DIRNAME/.." check-ignore --no-index ".env.vault"
  [ "$status" -eq 0 ]
}

@test "L2 does not re-ignore a baseline-negated dotenv path" {
  # The baseline ignores the dotenv family but re-allows committed templates via
  # negations (!.env.example, !.env.sample, …). A broad `.env` or `.env.*`
  # wildcard in L2 (below END, evaluated later) would silently re-hide those,
  # violating negation discipline (gitignore-standard.md#negation-discipline).
  # Specific patterns like `.env.local` are fine; only the broad wildcard forms
  # (optionally with a leading `/` or trailing whitespace) are forbidden.
  local l2
  l2="$(awk -v e="$END_MARKER" 'past { print } $0 == e { past = 1 }' "$GITIGNORE")"
  run grep -Exq '/?\.env(\.\*)?\s*' <<< "$l2"
  [ "$status" -ne 0 ] || {
    echo "L2 contains a broad .env or .env.* wildcard that re-ignores baseline-negated templates — remove it from below the END marker."
    return 1
  }
}
