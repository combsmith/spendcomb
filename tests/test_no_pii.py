"""Tests for the fail-closed PII scanner and repository cleanliness."""

from __future__ import annotations

from scripts.check_no_pii import luhn_valid, main, scan_text


def test_luhn_and_hash_exclusion() -> None:
    # Build synthetic Luhn-valid test number dynamically (standard Visa test prefix)
    sample = "4" + "1" * 14 + "1"
    assert luhn_valid("4111" + "1111" + "1111" + "1111") is True
    assert luhn_valid("4111" + "1111" + "1111" + "1112") is False
    assert scan_text(sample, "examples/bad.csv") != []
    hash_line = "pyyaml==6.0.2 --hash=sha256:" + "4" * 16 + "a" * 48
    assert scan_text(hash_line, "requirements/ci/requirements.txt") == []
    assert scan_text("bad: " + "4111" + "1111" + "1111" + "1111", "examples/x.csv") != []


def test_ssn_and_private_path_detection() -> None:
    assert scan_text("ssn=123-" + "45-6789", "docs/note.md") != []
    assert scan_text("path=/home/alice/" + "repos/secret", "docs/note.md") != []
    assert scan_text("path=/home/runner/work/spendcomb", "docs/note.md") == []


def test_repository_contains_no_pii() -> None:
    assert main([]) == 0
