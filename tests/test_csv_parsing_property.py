"""Hypothesis property tests for fail-fast CSV date and decimal inference (#36)."""

from __future__ import annotations

import datetime
import tempfile
from decimal import Decimal
from pathlib import Path

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from spendcomb.adapters.csv_adapter import load_csv_transactions
from spendcomb.exceptions import ConfigurationError


def _format_amount(cents: int, dec_sep: str) -> str:
    thou_sep = "." if dec_sep == "," else ","
    whole, frac = divmod(cents, 100)
    if whole >= 1000:
        whole_s = f"{whole:,}".replace(",", thou_sep)
    else:
        whole_s = str(whole)
    return f"{whole_s}{dec_sep}{frac:02d}"


def _format_slash_date(d: datetime.date, order: str) -> str:
    if order == "DMY":
        return f"{d.day:02d}/{d.month:02d}/{d.year:04d}"
    return f"{d.month:02d}/{d.day:02d}/{d.year:04d}"


@settings(max_examples=300, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(
    order=st.sampled_from(["DMY", "MDY"]),
    dec_sep=st.sampled_from([".", ","]),
    rows=st.lists(
        st.tuples(
            st.dates(
                min_value=datetime.date(2024, 1, 1),
                max_value=datetime.date(2026, 12, 31),
            ),
            st.one_of(
                st.integers(min_value=1, max_value=500_000_000).map(lambda c: (c, False)),
                st.integers(min_value=1, max_value=999).map(lambda k: (k * 100_000, True)),
            ),
        ),
        min_size=1,
        max_size=8,
    ),
)
def test_csv_date_and_decimal_inference_never_silently_misreads(
    order: str,
    dec_sep: str,
    rows: list[tuple[datetime.date, tuple[int, bool]]],
) -> None:
    lines = ["date,payee,amount"]
    expected: list[tuple[datetime.date, Decimal]] = []
    has_date_evidence = False
    has_dec_evidence = False
    has_ambig_amt = False
    for d, (cents, use_int_thousands) in rows:
        if d.day > 12:
            has_date_evidence = True
        if use_int_thousands:
            # Whole thousands formatted with only a single separator (e.g. "1,234" or "1.234")
            thou_sep = "." if dec_sep == "," else ","
            whole = cents // 100
            amt_str = f"{whole:,}".replace(",", thou_sep)
            has_ambig_amt = True
            expected.append((d, Decimal(whole)))
        else:
            amt_str = _format_amount(cents, dec_sep)
            has_dec_evidence = True
            expected.append((d, Decimal(cents) / Decimal(100)))
        lines.append(f'{_format_slash_date(d, order)},Shop,"{amt_str}"')

    with tempfile.TemporaryDirectory() as tmp:
        csv_path = Path(tmp) / "gen.csv"
        csv_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        try:
            txs = load_csv_transactions(csv_path)
        except ConfigurationError:
            assert (not has_date_evidence) or (has_ambig_amt and not has_dec_evidence)
            return
        assert has_date_evidence
        assert (not has_ambig_amt) or has_dec_evidence
        actual = [(t.posted_date, t.amount.quantize(Decimal("0.01"))) for t in txs]
        expected_q = [(d, a.quantize(Decimal("0.01"))) for d, a in expected]
        assert actual == expected_q
