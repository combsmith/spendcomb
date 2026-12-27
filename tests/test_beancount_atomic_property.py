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


@given(
    payee=st.text(_SAFE_CHARS, min_size=1, max_size=24),
    comment=st.text(_SAFE_CHARS, min_size=0, max_size=24),
    detail=st.text(_SAFE_CHARS, min_size=1, max_size=36),
    cents=st.integers(min_value=1, max_value=99999),
    flag_tx=st.booleans(),
    use_crlf=st.booleans(),
    with_score=st.booleans(),
)
def test_beancount_batch_annotate_property_idempotent_and_valid(
    payee: str,
    comment: str,
    detail: str,
    cents: int,
    flag_tx: bool,
    use_crlf: bool,
    with_score: bool,
) -> None:
    from decimal import Decimal

    from spendcomb.models import Finding

    eol = "\r\n" if use_crlf else "\n"
    amount_str = f"{cents // 100}.{cents % 100:02d}"
    comment_part = f" ; {comment}" if comment else ""
    main_src = (
        f'option "operating_currency" "USD"{eol}'
        f'include "sub.bean"{eol}'
        f"2026-01-01 open Liabilities:CardA USD{eol}"
        f"2026-01-01 open Expenses:Misc USD{eol}"
        f'2026-12-01 * "{payee}" "Main"{comment_part}{eol}'
        f'  spendcomb_id: "BP-1"{eol}'
        f"  Liabilities:CardA -{amount_str} USD{eol}"
        f"  Expenses:Misc {amount_str} USD{eol}"
    )
    sub_src = (
        f'2026-12-02 * "{payee}" "Sub"{comment_part}{eol}'
        f'  spendcomb_id: "BP-2"{eol}'
        f"  Liabilities:CardA -{amount_str} USD{eol}"
        f"  Expenses:Misc {amount_str} USD{eol}"
    )
    score = Decimal("0.875") if with_score else None
    findings = [
        Finding(
            rule_id="duplicate_charge",
            severity="high",
            title="Dup",
            detail=detail,
            account="Liabilities:CardA",
            currency="USD",
            amount=Decimal(amount_str),
            event_date=datetime.date(2026, 12, 1),
            tx_id="BP-1",
            merchant_key="bp",
            score=score,
        ),
        Finding(
            rule_id="mad_outlier",
            severity="medium",
            title="Outlier",
            detail=detail,
            account="Liabilities:CardA",
            currency="USD",
            amount=Decimal(amount_str),
            event_date=datetime.date(2026, 12, 2),
            tx_id="BP-2",
            merchant_key="bp",
            score=score,
        ),
    ]
    with tempfile.TemporaryDirectory() as tmp:
        main = Path(tmp) / "main.bean"
        sub = Path(tmp) / "sub.bean"
        main.write_bytes(main_src.encode("utf-8"))
        sub.write_bytes(sub_src.encode("utf-8"))
        adapter = BeancountAdapter(main, flag_transactions=flag_tx)
        first = adapter.annotate_findings_batch(findings, write=True)
        assert first.annotated == 2
        main_bytes = main.read_bytes()
        sub_bytes = sub.read_bytes()
        _, errors, _ = _load_beancount_uncached(main)
        assert errors == []
        main_txt = main_bytes.decode("utf-8")
        sub_txt = sub_bytes.decode("utf-8")
        main_hdr = main_txt.splitlines()[4]
        sub_hdr = sub_txt.splitlines()[0]
        if not flag_tx:
            assert main_hdr.startswith('2026-12-01 * "')
            assert sub_hdr.startswith('2026-12-02 * "')
            assert "#anomaly" not in main_hdr.split(";", 1)[0]
            assert "#anomaly" not in sub_hdr.split(";", 1)[0]
        else:
            assert main_hdr.startswith('2026-12-01 ! "')
            assert sub_hdr.startswith('2026-12-02 ! "')
            assert "#anomaly" in main_hdr.split(";", 1)[0]
            assert "#anomaly" in sub_hdr.split(";", 1)[0]
        if use_crlf:
            assert "\r\n" in main_txt and "\n" not in main_txt.replace("\r\n", "")
            assert "\r\n" in sub_txt and "\n" not in sub_txt.replace("\r\n", "")
        else:
            assert "\r" not in main_txt and "\r" not in sub_txt
        second = adapter.annotate_findings_batch(findings, write=True)
        assert second.annotated == 0
        assert second.already_up_to_date == 2
        assert second.files_written == ()
        assert main.read_bytes() == main_bytes
        assert sub.read_bytes() == sub_bytes


@given(
    payee=st.text(_SAFE_CHARS, min_size=1, max_size=20),
    comment=st.text(_SAFE_CHARS, min_size=0, max_size=20),
    cents=st.integers(min_value=1, max_value=99999),
    flag_tx=st.booleans(),
    use_crlf=st.booleans(),
    verdict=st.sampled_from(["legit", "fraud", "cancel", "ignore"]),
)
def test_beancount_batched_verdict_import_property_valid_and_lossless(
    payee: str,
    comment: str,
    cents: int,
    flag_tx: bool,
    use_crlf: bool,
    verdict: str,
) -> None:
    from decimal import Decimal

    from spendcomb.beancount_mutations import apply_beancount_verdict_patch
    from spendcomb.config import SpendCombConfig
    from spendcomb.normalize import normalize_merchant
    from spendcomb.state import tx_fingerprint
    from spendcomb.verdict_patch import parse_verdict_patch_data

    eol = "\r\n" if use_crlf else "\n"
    amount_str = f"{cents // 100}.{cents % 100:02d}"
    comment_part = f" ; {comment}" if comment else ""
    bal_str = f"{(cents * 2) // 100}.{(cents * 2) % 100:02d}"
    main_src = (
        f'option "operating_currency" "USD"{eol}'
        f'include "subscriptions.bean"{eol}'
        f"2026-01-01 open Liabilities:CardA USD{eol}"
        f"2026-01-01 open Expenses:Misc USD{eol}"
        f'2026-12-01 * "{payee}" "First"{comment_part}{eol}'
        f'  spendcomb_id: "VI-1"{eol}'
        f"  Liabilities:CardA -{amount_str} USD{eol}"
        f"  Expenses:Misc {amount_str} USD{eol}"
        f'2026-12-02 * "{payee}" "Second"{comment_part}{eol}'
        f'  spendcomb_id: "VI-2"{eol}'
        f"  Liabilities:CardA -{amount_str} USD{eol}"
        f"  Expenses:Misc {amount_str} USD{eol}"
        f"2026-12-03 balance Liabilities:CardA -{bal_str} USD{eol}"
    )
    subs_src = (
        f'2026-11-01 custom "spendcomb-subscription" "club" {amount_str} USD{eol}'
        f'  account: "Liabilities:CardA"{eol}'
        f'  cadence: "monthly"{eol}'
        f'  merchant_match: "^club$"{eol}'
        f'  status: "active"{eol}'
    )
    m1 = normalize_merchant(payee, "First")
    m2 = normalize_merchant(payee, "Second")
    fp1 = tx_fingerprint(
        "Liabilities:CardA", "USD", datetime.date(2026, 12, 1), Decimal(amount_str), m1
    )
    fp2 = tx_fingerprint(
        "Liabilities:CardA", "USD", datetime.date(2026, 12, 2), Decimal(amount_str), m2
    )
    v1: dict[str, str] = {
        "tx_id": "VI-1",
        "fingerprint": fp1,
        "verdict": verdict,
        "reviewed_at": "2026-12-10",
    }
    if verdict == "cancel":
        v1["subscription_slug"] = "club"
    patch = parse_verdict_patch_data(
        {
            "schema_version": 1,
            "verdicts": [
                v1,
                {
                    "tx_id": "VI-2",
                    "fingerprint": fp2,
                    "verdict": "legit",
                    "reviewed_at": "2026-12-10",
                },
            ],
            "refunds": [
                {
                    "tx_id": "VI-1",
                    "fingerprint": fp1,
                    "subscription_slug": "club",
                    "expected_refund": amount_str,
                    "refund_due_by": "2026-12-25",
                }
            ],
        }
    )
    with tempfile.TemporaryDirectory() as tmp:
        main = Path(tmp) / "main.bean"
        subs = Path(tmp) / "subscriptions.bean"
        state = Path(tmp) / "state.yaml"
        main.write_bytes(main_src.encode("utf-8"))
        subs.write_bytes(subs_src.encode("utf-8"))
        cfg = SpendCombConfig(flag_transactions=flag_tx)
        apply_beancount_verdict_patch(
            patch,
            target_path=main,
            state_path=state,
            cfg=cfg,
            write=True,
            default_reviewed_at=datetime.date(2026, 12, 10),
        )
        _, errors, _ = _load_beancount_uncached(main)
        assert errors == []
        out_main = main.read_text(encoding="utf-8")
        assert (
            f"balance Liabilities:CardA -{(cents * 2) // 100}.{(cents * 2) % 100:02d} USD"
            in out_main
        )
        if comment:
            matching_headers = [
                line
                for line in out_main.splitlines()
                if (line.startswith("2026-12-01 ") or line.startswith("2026-12-02 "))
                and line.endswith(f"; {comment}")
            ]
            assert len(matching_headers) == 2
        if use_crlf:
            raw_b = main.read_bytes().decode("utf-8")
            assert "\r\n" in raw_b and "\n" not in raw_b.replace("\r\n", "")
