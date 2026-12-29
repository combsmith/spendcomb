"""Characterization tests for linear-time parsing of metadata, rules, and store codes (#119)."""

from __future__ import annotations

from pathlib import Path

import pytest

from spendcomb.adapters.beancount_adapter import _split_meta_value_and_tail
from spendcomb.adapters.hledger_rules import load_hledger_rules_profile
from spendcomb.exceptions import ConfigurationError
from spendcomb.normalize import _is_store_suffix_token


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ('  note: "a; b"  ; tail\n', ("  note: ", '"a; b"', "  ; tail\n")),
        ('\tnote:\t"x"\r\n', ("\tnote:\t", '"x"', "\r\n")),
        ("  note:", ("  note:", "", "")),
        ("  note:   \n", ("  note:   ", "", "\n")),
        ("  a-b_1:c:d", ("  a-b_1:", "c:d", "")),
        ('note: "unindented"\n', None),
        ('  Note: "uppercase"\n', None),
        ("  note\n", None),
        ("", None),
    ],
)
def test_split_meta_value_and_tail(line: str, expected: tuple[str, str, str] | None) -> None:
    assert _split_meta_value_and_tail(line) == expected


@pytest.mark.parametrize(
    ("token", "expected"),
    [
        ("*1234", True),
        ("*AB1C", True),
        ("*ABC1", True),
        ("*1ABC", True),
        ("*AB1C.", True),
        ("*AB1", False),
        ("*ABCD", False),
        ("*AB-12", False),
        ("*AB1\u00e9", False),
        ("**AB12", False),
    ],
)
def test_star_code_suffix_tokens(token: str, expected: bool) -> None:
    assert _is_store_suffix_token(token) is expected


@pytest.mark.parametrize("gap", [" ", "\t", "   ", "\u00a0"])
def test_rules_directive_name_ends_at_first_whitespace(tmp_path: Path, gap: str) -> None:
    rules = tmp_path / "bank.csv.rules"
    rules.write_text(f"include{gap}other rules\n", encoding="utf-8")
    with pytest.raises(ConfigurationError, match=r"line 1 \(include\): unsupported directive"):
        load_hledger_rules_profile(rules)
