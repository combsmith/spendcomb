"""POC Gate #2: Hypothesis property tests (1,000 examples) for lossless Beancount writes."""

from __future__ import annotations

import datetime
import tempfile
from pathlib import Path

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from spendcomb.adapters.beancount_adapter import BeancountAdapter, _load_beancount_uncached
from spendcomb.models import VerdictRecord

settings.register_profile(
    "ci",
    max_examples=1000,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow],
)
settings.load_profile("ci")

_SAFE_CHARS = st.characters(
    whitelist_categories=("Lu", "Ll", "Nd", "Zs"),
    blacklist_characters=('"', "\\", "\n", "\r", ";"),
)


@given(
    payee=st.text(_SAFE_CHARS, min_size=1, max_size=24),
    narration=st.text(_SAFE_CHARS, min_size=0, max_size=24),
    comment=st.text(_SAFE_CHARS, min_size=0, max_size=24),
    existing_tag=st.sampled_from(["", " #existing", " #travel", " #anomaly"]),
    include_link=st.booleans(),
    cents=st.integers(min_value=1, max_value=99999),
    flag_tx=st.booleans(),
    verdict=st.sampled_from(["legit", "fraud", "cancel", "ignore"]),
    second_verdict=st.sampled_from(["legit", "fraud", "cancel", "ignore"]),
)
def test_beancount_write_is_valid_idempotent_and_lossless(
    payee: str,
    narration: str,
    comment: str,
    existing_tag: str,
    include_link: bool,
    cents: int,
    flag_tx: bool,
    verdict: str,
    second_verdict: str,
) -> None:
    amount_str = f"{cents // 100}.{cents % 100:02d}"
    link_part = " ^inv-42" if include_link else ""
    comment_part = f" ; {comment}" if comment else ""
    header = f'2026-12-01 * "{payee}" "{narration}"{existing_tag}{link_part}{comment_part}\n'
    posting_a = f"  Liabilities:CardA -{amount_str} USD\n"
    posting_b = f"  Expenses:Misc {amount_str} USD\n"
    balance_line = "2026-12-02 balance Liabilities:CardA -" + amount_str + " USD\n"
    source = (
        'option "operating_currency" "USD"\n'
        "2026-01-01 open Liabilities:CardA USD\n"
        "2026-01-01 open Expenses:Misc USD\n"
        + header
        + '  spendcomb_id: "PROP-1"\n'
        + posting_a
        + posting_b
        + balance_line
    )
    with tempfile.TemporaryDirectory() as tmp:
        main = Path(tmp) / "main.bean"
        main.write_text(source, encoding="utf-8")
        adapter = BeancountAdapter(main, flag_transactions=flag_tx)
        adapter.load_transactions()
        rec = VerdictRecord(
            tx_id="PROP-1",
            fingerprint="fp",
            verdict=verdict,  # type: ignore[arg-type]
            reviewed_at=datetime.date(2026, 12, 23),
            note="note",
        )
        assert adapter.apply_verdict(rec, write=True) is True
        first = main.read_text(encoding="utf-8")
        _, errors, _ = _load_beancount_uncached(main)
        assert errors == []
        assert posting_a in first and posting_b in first and balance_line in first
        assert 'spendcomb_status: "reviewed"' in first
        if comment:
            assert first.splitlines()[3].endswith(f"; {comment}")
        if not flag_tx:
            assert first.splitlines()[3].startswith("2026-12-01 * ")
        # Re-applying the exact same verdict must be byte-idempotent.
        assert adapter.apply_verdict(rec, write=True) is True
        assert main.read_text(encoding="utf-8") == first

        # Transition to a second verdict: preserve comments/links/other tags/user #anomaly,
        # clear SpendComb-owned #anomaly on non-fraud, keep 0 load errors & byte-idempotence.
        rec2 = VerdictRecord(
            tx_id="PROP-1",
            fingerprint="fp",
            verdict=second_verdict,  # type: ignore[arg-type]
            reviewed_at=datetime.date(2026, 12, 24),
            note="note2",
        )
        assert adapter.apply_verdict(rec2, write=True) is True
        second = main.read_text(encoding="utf-8")
        _, errors2, _ = _load_beancount_uncached(main)
        assert errors2 == []
        hdr2 = second.splitlines()[3]
        code2 = hdr2.split(";", 1)[0]
        assert 'spendcomb_status: "reviewed"' in second
        assert posting_a in second and posting_b in second and balance_line in second
        if comment:
            assert hdr2.endswith(f"; {comment}")
        if include_link:
            assert "^inv-42" in code2
        if existing_tag in (" #existing", " #travel"):
            assert existing_tag.strip() in code2
        if existing_tag == " #anomaly":
            assert " #anomaly" in code2
        elif second_verdict != "fraud":
            assert " #anomaly" not in code2
        else:
            assert " #anomaly" in code2
        assert adapter.apply_verdict(rec2, write=True) is True
        assert main.read_text(encoding="utf-8") == second
