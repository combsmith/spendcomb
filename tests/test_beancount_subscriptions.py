"""Unit and Hypothesis round-trip tests for user-owned subscriptions.bean parsing."""

from __future__ import annotations

import datetime
import re
from decimal import Decimal
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from spendcomb.adapters.beancount_adapter import BeancountAdapter
from spendcomb.adapters.beancount_subscriptions import (
    append_subscription_directive_text,
    apply_subscription_directive_edit,
    format_subscription_directive,
    load_user_subscription_directives,
    parse_subscriptions_bean,
)
from spendcomb.exceptions import ConfigurationError, UnsafeEndpointError
from spendcomb.models import CADENCE_MAX_AGE_DAYS, SubscriptionRule


def _write_subs(tmp_path: Path, body: str) -> Path:
    path = tmp_path / "subscriptions.bean"
    path.write_text(body, encoding="utf-8")
    return path


def test_missing_file_returns_empty_and_works_without_main_include(tmp_path: Path) -> None:
    assert parse_subscriptions_bean(tmp_path) == []
    _write_subs(
        tmp_path,
        '2026-12-01 custom "spendcomb-subscription" "streamco" 14.990 USD\n'
        '  account: "Liabilities:CardA"\n'
        '  cadence: "monthly"\n',
    )
    parsed = load_user_subscription_directives(tmp_path)
    assert len(parsed) == 1
    item = parsed[0]
    assert item.rule.slug == "streamco"
    assert item.rule.merchant_match == re.escape("streamco")
    assert item.rule.expected_amount == Decimal("14.990")
    assert item.rule.expected_amount.as_tuple() == Decimal("14.990").as_tuple()
    assert item.explicit_status is None
    assert "status" not in item.present_fields
    assert "merchant_match" not in item.present_fields
    assert {"slug", "expected_amount", "currency", "account", "cadence"} <= item.present_fields
    assert item.read_only is False
    assert item.source_file == "subscriptions.bean"
    assert item.source_line == 1


def test_parses_all_fields_native_and_quoted_forms(tmp_path: Path) -> None:
    _write_subs(
        tmp_path,
        '2026-11-30 custom "spendcomb-subscription" "cloud-box" 20.50 USD\n'
        '  account: "Liabilities:CardA"\n'
        '  cadence: "monthly"\n'
        '  merchant_match: "cloud[- ]?box"\n'
        '  status: "canceled"\n'
        "  canceled_at: 2026-11-30\n"
        "  expected_refund: 5.00 USD\n"
        "  refund_due_by: 2026-12-15\n"
        "  refund_cleared_at: 2026-12-10\n"
        "  refund_requested_at: 2026-11-29\n"
        '2026-12-01 custom "spendcomb-subscription" "music-plus" 9.99 USD\n'
        '  account: "Assets:Checking"\n'
        '  cadence: "monthly"\n'
        '  status: "active"\n'
        '  canceled_at: "2026-12-01"\n'
        '  expected_refund: "4.50 USD"\n'
        '  refund_due_by: "2026-12-20"\n'
        '2026-12-02 custom "spendcomb-subscription" "news-daily" 12.00 USD\n'
        '  account: "Assets:Checking"\n'
        '  cadence: "monthly"\n'
        "  expected_refund: 3.00\n"
        "  refund_due_by: 2026-12-22\n",
    )
    items = parse_subscriptions_bean(tmp_path)
    assert [i.rule.slug for i in items] == ["cloud-box", "music-plus", "news-daily"]
    first = items[0]
    assert first.explicit_status == "canceled"
    assert first.rule.canceled_at == datetime.date(2026, 11, 30)
    assert first.rule.expected_refund == Decimal("5.00")
    assert first.rule.expected_refund.as_tuple() == Decimal("5.00").as_tuple()
    assert first.rule.refund_due_by == datetime.date(2026, 12, 15)
    assert first.rule.refund_cleared_at == datetime.date(2026, 12, 10)
    assert first.rule.refund_requested_at == datetime.date(2026, 11, 29)
    assert "status" in first.present_fields

    second = items[1]
    assert second.explicit_status == "active"
    assert second.rule.expected_refund == Decimal("4.50")
    assert second.rule.canceled_at == datetime.date(2026, 12, 1)

    third = items[2]
    assert third.rule.expected_refund == Decimal("3.00")
    assert third.explicit_status is None


def test_foreign_subscription_directive_read_only_and_unrelated_skipped(tmp_path: Path) -> None:
    _write_subs(
        tmp_path,
        '2026-12-01 custom "subscription" "other-tool-only"\n'
        '2026-12-01 custom "subscription" "other-tool-price" 10.00 USD\n'
        '2026-12-02 custom "subscription" "read-only-sub" 19.99 USD\n'
        '  account: "Liabilities:CardA"\n'
        '  cadence: "annual"\n'
        '  status: "cancel_pending"\n',
    )
    items = parse_subscriptions_bean(tmp_path)
    assert len(items) == 1
    assert items[0].rule.slug == "read-only-sub"
    assert items[0].read_only is True
    assert items[0].explicit_status == "cancel_pending"
    assert items[0].source_line == 3

    rendered = format_subscription_directive(
        items[0].rule, directive_date=datetime.date(2026, 12, 2)
    )
    assert 'custom "spendcomb-subscription"' in rendered
    assert 'custom "subscription"' not in rendered


def test_generated_file_never_parsed_even_when_both_included(tmp_path: Path) -> None:
    main = tmp_path / "main.bean"
    main.write_text(
        'option "operating_currency" "USD"\n'
        'include "spendcomb-detected.bean"\n'
        'include "subscriptions.bean"\n',
        encoding="utf-8",
    )
    (tmp_path / "spendcomb-detected.bean").write_text(
        "; Generated by SpendComb — DO NOT EDIT (this file is regenerated and overwritten).\n"
        '2026-12-01 custom "spendcomb-subscription" "detected-only" 9.99 USD\n'
        '  account: "Liabilities:CardA"\n'
        '  cadence: "monthly"\n',
        encoding="utf-8",
    )
    _write_subs(
        tmp_path,
        'include "spendcomb-detected.bean"\n'
        '2026-12-01 custom "spendcomb-subscription" "user-rule" 15.00 USD\n'
        '  account: "Liabilities:CardA"\n'
        '  cadence: "monthly"\n',
    )
    items = load_user_subscription_directives(tmp_path)
    assert [i.rule.slug for i in items] == ["user-rule"]
    with pytest.raises(ConfigurationError, match="spendcomb-detected.bean"):
        parse_subscriptions_bean(tmp_path, filename="spendcomb-detected.bean")
    with pytest.raises(UnsafeEndpointError):
        parse_subscriptions_bean(tmp_path, filename="../subscriptions.bean")

    # Symlink from subscriptions.bean -> spendcomb-detected.bean is blocked
    sym_dir = tmp_path / "sym"
    sym_dir.mkdir()
    det = sym_dir / "spendcomb-detected.bean"
    det.write_text("; gen\n", encoding="utf-8")
    (sym_dir / "subscriptions.bean").symlink_to(det)
    with pytest.raises(UnsafeEndpointError, match="symlink"):
        load_user_subscription_directives(sym_dir)

    # Hard link from subscriptions.bean -> spendcomb-detected.bean is blocked
    hl_dir = tmp_path / "hl"
    hl_dir.mkdir()
    hl_det = hl_dir / "spendcomb-detected.bean"
    hl_det.write_text("; gen\n", encoding="utf-8")
    import os

    os.link(hl_det, hl_dir / "subscriptions.bean")
    with pytest.raises(ConfigurationError, match="hard link"):
        load_user_subscription_directives(hl_dir)

    # Case variant and dot/empty filenames refused; missing ledger_root returns []
    for gen_name in ("SPENDCOMB-DETECTED.BEAN",):
        with pytest.raises(ConfigurationError, match="spendcomb-detected.bean"):
            parse_subscriptions_bean(tmp_path, filename=gen_name)
    for bad_name in ("", ".", "./spendcomb-detected.bean"):
        with pytest.raises(UnsafeEndpointError):
            parse_subscriptions_bean(tmp_path, filename=bad_name)
    assert parse_subscriptions_bean(tmp_path / "does_not_exist") == []


@pytest.mark.parametrize(
    ("body", "err_match"),
    [
        (
            '2026-12-01 custom "spendcomb-subscription" "zero" 0.00 USD\n'
            '  account: "Liabilities:CardA"\n'
            '  cadence: "monthly"\n',
            r"subscriptions\.bean:1.*> 0",
        ),
        (
            '2026-12-01 custom "spendcomb-subscription" "neg" -5.00 USD\n'
            '  account: "Liabilities:CardA"\n'
            '  cadence: "monthly"\n',
            r"subscriptions\.bean:1.*> 0",
        ),
        (
            '2026-12-01 custom "spendcomb-subscription" "notamt" "5.00"\n'
            '  account: "Liabilities:CardA"\n'
            '  cadence: "monthly"\n',
            r"subscriptions\.bean:1.*Amount",
        ),
        (
            '2026-12-01 custom "spendcomb-subscription" "baddate" 5.00 USD\n'
            '  account: "Liabilities:CardA"\n'
            '  cadence: "monthly"\n'
            '  canceled_at: "2026-02-30"\n',
            r"subscriptions\.bean:1.*canceled_at",
        ),
        (
            '2026-12-01 custom "spendcomb-subscription" "badstatus" 5.00 USD\n'
            '  account: "Liabilities:CardA"\n'
            '  cadence: "monthly"\n'
            '  status: "paused"\n',
            r"subscriptions\.bean:1.*status",
        ),
        (
            '2026-12-01 custom "spendcomb-subscription" "badcad" 5.00 USD\n'
            '  account: "Liabilities:CardA"\n'
            '  cadence: "daily"\n',
            r"subscriptions\.bean:1.*cadence",
        ),
        (
            '2026-12-01 custom "spendcomb-subscription" "nodue" 5.00 USD\n'
            '  account: "Liabilities:CardA"\n'
            '  cadence: "monthly"\n'
            "  expected_refund: 2.00 USD\n",
            r"subscriptions\.bean:1.*refund_due_by",
        ),
        (
            '2026-12-01 custom "spendcomb-subscription" "badcur" 5.00 USD\n'
            '  account: "Liabilities:CardA"\n'
            '  cadence: "monthly"\n'
            "  expected_refund: 2.00 EUR\n"
            "  refund_due_by: 2026-12-15\n",
            r"subscriptions\.bean:1.*currency EUR does not match.*USD",
        ),
        (
            '2026-12-01 custom "spendcomb-subscription" "badre" 5.00 USD\n'
            '  account: "Liabilities:CardA"\n'
            '  cadence: "monthly"\n'
            '  merchant_match: "[unclosed"\n',
            r"subscriptions\.bean:1.*merchant_match",
        ),
        (
            '2026-12-01 custom "spendcomb-subscription" "dup" 5.00 USD\n'
            '  account: "Liabilities:CardA"\n'
            '  cadence: "monthly"\n'
            '2026-12-02 custom "spendcomb-subscription" "dup" 6.00 USD\n'
            '  account: "Liabilities:CardA"\n'
            '  cadence: "monthly"\n',
            r"subscriptions\.bean:4.*duplicate subscription slug 'dup'",
        ),
        (
            "2026-12-01 * BROKEN SYNTAX\n",
            r"subscriptions\.bean:1.*syntax error",
        ),
        (
            '2026-12-01 custom "spendcomb-subscription" "badref" 5.00 USD\n'
            '  account: "Liabilities:CardA"\n'
            '  cadence: "monthly"\n'
            '  expected_refund: "abc USD"\n'
            "  refund_due_by: 2026-12-15\n",
            r"subscriptions\.bean:1.*expected_refund",
        ),
        (
            '2026-12-01 custom "spendcomb-subscription" "badacct" 5.00 USD\n'
            '  account: ""\n'
            '  cadence: "monthly"\n',
            r"subscriptions\.bean:1.*account",
        ),
        (
            '2026-12-01 custom "spendcomb-subscription" "wsacct" 5.00 USD\n'
            '  account: "   "\n'
            '  cadence: "monthly"\n',
            r"subscriptions\.bean:1.*account",
        ),
        (
            '2026-12-01 custom "spendcomb-subscription" "noccy" 5.00\n'
            '  account: "Liabilities:CardA"\n'
            '  cadence: "monthly"\n',
            r"subscriptions\.bean:1.*Amount",
        ),
        (
            '2026-12-01 custom "subscription" "badforeign" 5.00 USD\n'
            '  account: "Liabilities:CardA"\n'
            '  cadence: "monthly"\n'
            '  status: "paused"\n',
            r"subscriptions\.bean:1.*status",
        ),
        (
            '2026-12-01 custom "spendcomb-subscription" "nanref" 5.00 USD\n'
            '  account: "Liabilities:CardA"\n'
            '  cadence: "monthly"\n'
            '  expected_refund: "NaN USD"\n'
            "  refund_due_by: 2026-12-15\n",
            r"subscriptions\.bean:1.*finite",
        ),
        (
            '2026-12-01 custom "spendcomb-subscription" "infref" 5.00 USD\n'
            '  account: "Liabilities:CardA"\n'
            '  cadence: "monthly"\n'
            '  expected_refund: "Infinity USD"\n'
            "  refund_due_by: 2026-12-15\n",
            r"subscriptions\.bean:1.*finite",
        ),
        (
            '2026-12-01 custom "spendcomb-subscription" "hugeref" 5.00 USD\n'
            '  account: "Liabilities:CardA"\n'
            '  cadence: "monthly"\n'
            '  expected_refund: "1E+1000000 USD"\n'
            "  refund_due_by: 2026-12-15\n",
            r"subscriptions\.bean:1.*exponent",
        ),
        (
            '2026-12-01 custom "spendcomb-subscription" "negref" 5.00 USD\n'
            '  account: "Liabilities:CardA"\n'
            '  cadence: "monthly"\n'
            "  expected_refund: -2.00 USD\n"
            "  refund_due_by: 2026-12-15\n",
            r"subscriptions\.bean:1.*> 0",
        ),
        (
            '2026-12-01 custom "spendcomb-subscription" "qcur" 5.00 USD\n'
            '  account: "Liabilities:CardA"\n'
            '  cadence: "monthly"\n'
            '  expected_refund: "2.00 EUR"\n'
            "  refund_due_by: 2026-12-15\n",
            r"subscriptions\.bean:1.*currency EUR does not match.*USD",
        ),
        (
            '2026-12-01 custom "spendcomb-subscription" "baddue" 5.00 USD\n'
            '  account: "Liabilities:CardA"\n'
            '  cadence: "monthly"\n'
            "  expected_refund: 2.00 USD\n"
            '  refund_due_by: "2026-13-01"\n',
            r"subscriptions\.bean:1.*refund_due_by",
        ),
        (
            '2026-12-01 custom "spendcomb-subscription" "badclr" 5.00 USD\n'
            '  account: "Liabilities:CardA"\n'
            '  cadence: "monthly"\n'
            '  refund_cleared_at: "not-a-date"\n',
            r"subscriptions\.bean:1.*refund_cleared_at",
        ),
        (
            '2026-12-01 custom "spendcomb-subscription" "badreq" 5.00 USD\n'
            '  account: "Liabilities:CardA"\n'
            '  cadence: "monthly"\n'
            '  refund_requested_at: "2026-02-29"\n',
            r"subscriptions\.bean:1.*refund_requested_at",
        ),
        (
            "\n\n; comment\n\n"
            '2026-12-01 custom "spendcomb-subscription" "crossdup" 5.00 USD\n'
            '  account: "Liabilities:CardA"\n'
            '  cadence: "monthly"\n'
            '2026-12-02 custom "subscription" "crossdup" 5.00 USD\n'
            '  account: "Liabilities:CardA"\n'
            '  cadence: "monthly"\n',
            r"subscriptions\.bean:8.*duplicate subscription slug 'crossdup'",
        ),
        (
            '2026-12-01 custom "spendcomb-subscription" "nlre" 5.00 USD\n'
            '  account: "Liabilities:CardA"\n'
            '  cadence: "monthly"\n'
            '  merchant_match: "foo\nbar"\n',
            r"subscriptions\.bean:1.*merchant_match",
        ),
        (
            '2026-12-01 custom "spendcomb-subscription" "nlacct" 5.00 USD\n'
            '  account: "Liabilities:CardA\n"\n'
            '  cadence: "monthly"\n',
            r"subscriptions\.bean:1.*account",
        ),
    ],
)
def test_validation_errors_raise_configuration_error_with_file_and_line(
    tmp_path: Path, body: str, err_match: str
) -> None:
    _write_subs(tmp_path, body)
    with pytest.raises(ConfigurationError, match=err_match):
        parse_subscriptions_bean(tmp_path)


def test_format_directive_scientific_decimal_and_validation(tmp_path: Path) -> None:
    rule = SubscriptionRule(
        slug="sci-co",
        merchant_match=r"sci[- ]co",
        account="Liabilities:CardA",
        currency="USD",
        cadence="annual",
        expected_amount=Decimal("1E+2"),
        status="active",
    )
    rendered = format_subscription_directive(rule, directive_date=datetime.date(2026, 12, 5))
    assert "100 USD" in rendered
    assert "1E+2" not in rendered
    assert "expected_amount:" not in rendered
    _write_subs(tmp_path, rendered)
    parsed = parse_subscriptions_bean(tmp_path)
    assert parsed[0].rule.expected_amount == Decimal("100")

    with pytest.raises(ConfigurationError, match="directive_date"):
        format_subscription_directive(
            rule,
            directive_date=datetime.datetime(2026, 12, 5, 1, 2, tzinfo=datetime.UTC),
        )


def test_write_detected_formats_scientific_decimal(tmp_path: Path) -> None:
    from spendcomb.models import SubscriptionSeries

    main = tmp_path / "main.bean"
    main.write_text('option "operating_currency" "USD"\n', encoding="utf-8")
    adapter = BeancountAdapter(main, ledger_root=tmp_path)
    out = adapter.write_subscriptions_bean(
        [
            SubscriptionSeries(
                merchant_key="big-plan",
                account="Liabilities:CardA",
                currency="USD",
                cadence="annual",
                median_amount=Decimal("1E+2"),
                latest_amount=Decimal("1E+2"),
                trailing_12m_total=Decimal("1E+2"),
                annualized_run_rate=Decimal("1E+2"),
                last_date=datetime.date(2026, 12, 5),
                charge_count=2,
            )
        ]
    )
    text = out.read_text(encoding="utf-8")
    assert "100 USD" in text
    assert "1E+2" not in text

    out_tz = adapter.write_subscriptions_bean(
        [
            SubscriptionSeries(
                merchant_key="tz-plan",
                account="Liabilities:CardA",
                currency="USD",
                cadence="monthly",
                median_amount=Decimal("14.990"),
                latest_amount=Decimal("14.990"),
                trailing_12m_total=Decimal("179.880"),
                annualized_run_rate=Decimal("179.880"),
                last_date=datetime.date(2026, 12, 5),
                charge_count=12,
            )
        ]
    )
    tz_text = out_tz.read_text(encoding="utf-8")
    assert "14.990 USD" in tz_text
    assert 'annualized_run_rate: "179.880 USD"' in tz_text


def test_extra_validation_and_encoding_edge_cases(tmp_path: Path) -> None:
    # Non-UTF-8 bytes and raw NUL bytes fail closed
    (tmp_path / "subscriptions.bean").write_bytes(b"\xff\xfe; invalid\n")
    with pytest.raises(ConfigurationError, match="Non-UTF-8"):
        parse_subscriptions_bean(tmp_path)
    (tmp_path / "subscriptions.bean").write_bytes(b"; bad\x00byte\n")
    with pytest.raises(ConfigurationError, match="NUL byte"):
        parse_subscriptions_bean(tmp_path)

    # Extra edge cases: wrong arity, bad quoted refund, non-date canceled_at, empty slug
    for body, pattern in (
        ('2026-12-01 custom "spendcomb-subscription" "only-one"\n', r"subscriptions\.bean:1.*2"),
        (
            '2026-12-01 custom "spendcomb-subscription" "   " 5.00 USD\n'
            '  account: "Liabilities:CardA"\n  cadence: "monthly"\n',
            r"subscriptions\.bean:1.*slug",
        ),
        (
            '2026-12-01 custom "spendcomb-subscription" "badref2" 5.00 USD\n'
            '  account: "Liabilities:CardA"\n  cadence: "monthly"\n'
            '  expected_refund: "1 2 3"\n  refund_due_by: 2026-12-15\n',
            r"subscriptions\.bean:1.*expected_refund",
        ),
        (
            '2026-12-01 custom "spendcomb-subscription" "badref3" 5.00 USD\n'
            '  account: "Liabilities:CardA"\n  cadence: "monthly"\n'
            "  expected_refund: TRUE\n  refund_due_by: 2026-12-15\n",
            r"subscriptions\.bean:1.*expected_refund",
        ),
        (
            '2026-12-01 custom "spendcomb-subscription" "baddt" 5.00 USD\n'
            '  account: "Liabilities:CardA"\n  cadence: "monthly"\n'
            "  canceled_at: 123\n",
            r"subscriptions\.bean:1.*canceled_at",
        ),
        (
            '2026-12-01 custom "spendcomb-subscription" "badstr" 5.00 USD\n'
            '  account: "Liabilities:CardA"\n  cadence: 42\n',
            r"subscriptions\.bean:1.*cadence",
        ),
        (
            '2026-12-01 custom "spendcomb-subscription" "badre2" 5.00 USD\n'
            '  account: "Liabilities:CardA"\n  cadence: "monthly"\n'
            '  merchant_match: "   "\n',
            r"subscriptions\.bean:1.*merchant_match",
        ),
    ):
        _write_subs(tmp_path, body)
        with pytest.raises(ConfigurationError, match=pattern):
            parse_subscriptions_bean(tmp_path)

    # Unrelated custom directive type and foreign numeric cadence are ignored
    _write_subs(
        tmp_path,
        '2026-12-01 custom "budget" "food" 500.00 USD\n'
        '2026-12-01 custom "subscription" "other-days" 10.00 USD\n'
        '  account: "Liabilities:CardA"\n'
        "  cadence: 30\n",
    )
    assert parse_subscriptions_bean(tmp_path) == []

    # Invalid format_subscription_directive inputs raise ConfigurationError
    base = SubscriptionRule(
        slug="ok",
        merchant_match="ok",
        account="Liabilities:CardA",
        currency="USD",
        cadence="monthly",
        expected_amount=Decimal("5.00"),
    )
    from dataclasses import replace

    dt = datetime.date(2026, 12, 5)
    for bad_rule, pattern in (
        (replace(base, slug="   "), "slug"),
        (replace(base, cadence="daily"), "cadence"),  # type: ignore[arg-type]
        (replace(base, status="paused"), "status"),  # type: ignore[arg-type]
        (replace(base, merchant_match="  "), "merchant_match"),
        (replace(base, merchant_match="[bad"), "merchant_match"),
        (replace(base, merchant_match="foo\nbar"), "merchant_match"),
        (replace(base, merchant_match="foo\rbar"), "merchant_match"),
        (replace(base, merchant_match="foo\x00bar"), "merchant_match"),
        (replace(base, account="  "), "account"),
        (replace(base, currency="123"), "currency"),
    ):
        with pytest.raises(ConfigurationError, match=pattern):
            format_subscription_directive(bad_rule, directive_date=dt)


_ACCOUNTS = st.sampled_from(
    ["Liabilities:CardA", "Liabilities:Card-2", "Assets:Checking", "Expenses:Software"]
)
_CURRENCIES = st.sampled_from(["USD", "EUR", "GBP", "CAD"])
_CADENCES = st.sampled_from(sorted(CADENCE_MAX_AGE_DAYS))
_STATUSES = st.sampled_from(["active", "cancel_pending", "canceled"])
_DATES = st.dates(min_value=datetime.date(2020, 1, 1), max_value=datetime.date(2030, 12, 31))
_SAFE_SLUG = st.text(
    alphabet=st.characters(whitelist_categories=("L", "N", "P", "S", "Zs")),
    min_size=1,
    max_size=24,
).filter(lambda s: bool(s.strip()) and "\r" not in s and "\n" not in s and "\x00" not in s)
_POSITIVE_DECIMALS = st.one_of(
    st.integers(min_value=1, max_value=999999).map(Decimal),
    st.builds(
        lambda whole, frac: Decimal(f"{whole}.{frac}"),
        whole=st.integers(min_value=0, max_value=999999),
        frac=st.text(alphabet="0123456789", min_size=1, max_size=6),
    ).filter(lambda d: d > Decimal("0")),
)


@st.composite
def _subscription_rules(draw: st.DrawFn) -> tuple[datetime.date, SubscriptionRule]:
    d_date = draw(_DATES)
    slug = draw(_SAFE_SLUG)
    raw_match = draw(
        st.one_of(st.just(re.escape(slug)), st.sampled_from([r"stream\s+co", r"a\"b"]))
    )
    has_refund = draw(st.booleans())
    expected_refund = draw(_POSITIVE_DECIMALS) if has_refund else None
    refund_due_by = draw(_DATES) if has_refund else draw(st.one_of(st.none(), _DATES))
    rule = SubscriptionRule(
        slug=slug,
        merchant_match=raw_match,
        account=draw(_ACCOUNTS),
        currency=draw(_CURRENCIES),
        cadence=draw(_CADENCES),  # type: ignore[arg-type]
        expected_amount=draw(_POSITIVE_DECIMALS),
        status=draw(_STATUSES),  # type: ignore[arg-type]
        canceled_at=draw(st.one_of(st.none(), _DATES)),
        expected_refund=expected_refund,
        refund_due_by=refund_due_by,
        refund_cleared_at=draw(st.one_of(st.none(), _DATES)),
        refund_requested_at=draw(st.one_of(st.none(), _DATES)),
    )
    return d_date, rule


@pytest.fixture(scope="module")
def _roundtrip_dir(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return tmp_path_factory.mktemp("sub_rt")


@settings(max_examples=1000, deadline=None)
@given(data=_subscription_rules())
def test_hypothesis_format_parse_roundtrip(
    _roundtrip_dir: Path,
    data: tuple[datetime.date, SubscriptionRule],
) -> None:
    from beancount import loader as bc_loader

    d_date, rule = data
    rendered = format_subscription_directive(rule, directive_date=d_date)
    _, load_errors, _ = bc_loader.load_string(rendered)
    assert load_errors == []
    (_roundtrip_dir / "subscriptions.bean").write_text(rendered, encoding="utf-8")
    parsed = parse_subscriptions_bean(_roundtrip_dir)
    assert len(parsed) == 1
    got = parsed[0]
    assert got.rule == rule
    assert got.rule.expected_amount.as_tuple() == rule.expected_amount.as_tuple()
    if rule.expected_refund is not None:
        assert got.rule.expected_refund is not None
        assert got.rule.expected_refund.as_tuple() == rule.expected_refund.as_tuple()
    assert got.explicit_status == rule.status
    assert got.read_only is False


def test_inplace_edit_noop_byte_identical_comments_clear_and_append(tmp_path: Path) -> None:
    # No-op leaves LF, CRLF, and missing-trailing-newline files byte-identical.
    for src in (
        '2026-12-01 custom "spendcomb-subscription" "streamco" 14.99 USD\n'
        '  account: "Liabilities:CardA"\n'
        '  cadence: "monthly"\n'
        '  status: "active"  ; keep note\n'
        "  expected_refund: 5.00 USD\n"
        "  refund_due_by: 2026-12-20\n",
        '2026-12-01 custom "spendcomb-subscription" "streamco" 14.99 USD\r\n'
        '  account: "Liabilities:CardA"\r\n'
        '  cadence: "monthly"\r\n'
        '  status: "active"  ; keep note\r\n'
        "  expected_refund: 5.00 USD\r\n"
        "  refund_due_by: 2026-12-20",
    ):
        same = apply_subscription_directive_edit(
            src,
            rel_file="subscriptions.bean",
            slug="streamco",
            set_fields={"status": "active", "expected_refund": Decimal("5.00")},
            clear_fields=("refund_cleared_at",),
        )
        assert same == src

    # Update one line preserving trailing comment, spacing, and CRLF; add missing line; clear line.
    crlf_src = (
        "; top comment\r\n"
        '2026-12-01 custom "spendcomb-subscription" "streamco" 14.99 USD\r\n'
        '  account: "Liabilities:CardA"\r\n'
        '  cadence: "monthly"\r\n'
        '  status: "active"  ; preserve me\r\n'
        "  expected_refund: 5.00 USD\r\n"
        "  refund_due_by: 2026-12-20\r\n"
        "  refund_cleared_at: 2026-12-10\r\n"
    )
    edited = apply_subscription_directive_edit(
        crlf_src,
        rel_file="subscriptions.bean",
        slug="streamco",
        set_fields={"status": "canceled", "canceled_at": datetime.date(2026, 12, 15)},
        clear_fields=("refund_cleared_at",),
    )
    assert edited == (
        "; top comment\r\n"
        '2026-12-01 custom "spendcomb-subscription" "streamco" 14.99 USD\r\n'
        '  account: "Liabilities:CardA"\r\n'
        '  cadence: "monthly"\r\n'
        '  status: "canceled"  ; preserve me\r\n'
        "  expected_refund: 5.00 USD\r\n"
        "  refund_due_by: 2026-12-20\r\n"
        "  canceled_at: 2026-12-15\r\n"
    )

    # Adding a field to an EOF-unterminated directive preserves no trailing newline.
    no_eof = (
        '2026-12-01 custom "spendcomb-subscription" "solo" 9.99 USD\n'
        '  account: "Liabilities:CardA"\n'
        '  cadence: "monthly"'
    )
    added = apply_subscription_directive_edit(
        no_eof,
        rel_file="subscriptions.bean",
        slug="solo",
        set_fields={"canceled_at": datetime.date(2026, 12, 2)},
    )
    assert added == (
        '2026-12-01 custom "spendcomb-subscription" "solo" 9.99 USD\n'
        '  account: "Liabilities:CardA"\n'
        '  cadence: "monthly"\n'
        "  canceled_at: 2026-12-02"
    )

    # Append preserves all prior bytes and line ending (CRLF) and creates missing file.
    rule = SubscriptionRule(
        slug="music-box",
        merchant_match="music-box",
        account="Assets:Checking",
        currency="USD",
        cadence="monthly",
        expected_amount=Decimal("7.50"),
    )
    main = tmp_path / "main.bean"
    main.write_text('option "operating_currency" "USD"\ninclude "subscriptions.bean"\n')
    adapter = BeancountAdapter(main, ledger_root=tmp_path)
    assert adapter.append_subscription_bean(rule, directive_date=datetime.date(2026, 12, 1)) is None
    assert not (tmp_path / "subscriptions.bean").exists()
    out_path = adapter.append_subscription_bean(
        rule, directive_date=datetime.date(2026, 12, 1), write=True
    )
    assert out_path == (tmp_path / "subscriptions.bean").resolve()
    assert (
        adapter.edit_subscriptions_bean("music-box", set_fields={"status": "canceled"}, write=False)
        is None
    )

    # Appending to CRLF file without trailing newline keeps existing bytes as exact prefix.
    prefix_raw = "; existing\r\n; line two"
    appended = append_subscription_directive_text(
        prefix_raw,
        rel_file="subscriptions.bean",
        rule=rule,
        directive_date=datetime.date(2026, 12, 3),
    )
    assert appended.startswith(prefix_raw + "\r\n")
    assert "\r\n" in appended[len(prefix_raw) :]
    assert "\n" not in appended.replace("\r\n", "")

    # Append to empty string and edit cadence/merchant_match/account + comment gap insertion.
    empty_app = append_subscription_directive_text(
        "", rel_file="subscriptions.bean", rule=rule, directive_date=datetime.date(2026, 12, 3)
    )
    assert empty_app.startswith('2026-12-03 custom "spendcomb-subscription" "music-box"')
    updated_meta = apply_subscription_directive_edit(
        '2026-12-01 custom "spendcomb-subscription" "m" 5.00 USD\n'
        '  account: "Assets:Old"\n'
        '  cadence: "monthly"\n'
        '  merchant_match: "old"\n'
        "  canceled_at: 2026-12-01;tight\n",
        rel_file="subscriptions.bean",
        slug="m",
        set_fields={
            "account": "Assets:New",
            "cadence": "annual",
            "merchant_match": r"new[- ]?co",
            "canceled_at": datetime.date(2026, 12, 2),
        },
    )
    assert '  account: "Assets:New"\n' in updated_meta
    assert '  cadence: "annual"\n' in updated_meta
    assert '  merchant_match: "new[- ]?co"\n' in updated_meta
    assert "  canceled_at: 2026-12-02 ;tight\n" in updated_meta


def test_inplace_edit_refusals_and_rollback(tmp_path: Path) -> None:
    from unittest.mock import patch

    from spendcomb.exceptions import LedgerRollbackError

    # Read-only custom "subscription" refused without modifying bytes.
    ro_src = (
        '2026-12-01 custom "subscription" "ro-plan" 12.00 USD\n'
        '  account: "Liabilities:CardA"\n'
        '  cadence: "monthly"\n'
    )
    with pytest.raises(ConfigurationError, match=r"subscriptions\.bean:1.*read-only"):
        apply_subscription_directive_edit(
            ro_src, rel_file="subscriptions.bean", slug="ro-plan", set_fields={"status": "canceled"}
        )

    # Multiline directive header (split line and helper checks) refused with file:line.
    from spendcomb.adapters.beancount_subscriptions import _is_single_line_directive_header

    assert (
        _is_single_line_directive_header('2026-12-01 custom "spendcomb-subscription" "ml-plan"\n')
        is False
    )
    assert (
        _is_single_line_directive_header('2026-12-01 custom "spendcomb-subscription" "unclosed\n')
        is False
    )
    assert (
        _is_single_line_directive_header(
            '2026-12-01 custom "spendcomb-subscription" "ok" 12.00 USD ; comment\n'
        )
        is True
    )
    ml_src = (
        '2026-12-01 custom "spendcomb-subscription" "ml-plan"\n'
        "  12.00 USD\n"
        '  account: "Liabilities:CardA"\n'
        '  cadence: "monthly"\n'
    )
    with pytest.raises(ConfigurationError, match=r"subscriptions\.bean:\d+"):
        apply_subscription_directive_edit(
            ml_src, rel_file="subscriptions.bean", slug="ml-plan", set_fields={"status": "canceled"}
        )

    # Forced multiline-header path raises ConfigurationError naming file:line.
    ok_src = (
        '2026-12-01 custom "spendcomb-subscription" "ok-hdr" 12.00 USD\n'
        '  account: "Liabilities:CardA"\n'
        '  cadence: "monthly"\n'
    )
    with (
        patch(
            "spendcomb.adapters.beancount_subscriptions._is_single_line_directive_header",
            return_value=False,
        ),
        pytest.raises(ConfigurationError, match=r"subscriptions\.bean:1.*multiline"),
    ):
        apply_subscription_directive_edit(
            ok_src, rel_file="subscriptions.bean", slug="ok-hdr", set_fields={"status": "canceled"}
        )

    # Invalid edit combinations fail closed.
    valid_src = (
        '2026-12-01 custom "spendcomb-subscription" "ok-plan" 12.00 USD\n'
        '  account: "Liabilities:CardA"\n'
        '  cadence: "monthly"\n'
    )
    with pytest.raises(ConfigurationError, match="both set and cleared"):
        apply_subscription_directive_edit(
            valid_src,
            rel_file="subscriptions.bean",
            slug="ok-plan",
            set_fields={"status": "canceled"},
            clear_fields=("status",),
        )
    with pytest.raises(ConfigurationError, match="cannot clear required"):
        apply_subscription_directive_edit(
            valid_src,
            rel_file="subscriptions.bean",
            slug="ok-plan",
            clear_fields=("account",),
        )
    with pytest.raises(ConfigurationError, match="unsupported"):
        apply_subscription_directive_edit(
            valid_src,
            rel_file="subscriptions.bean",
            slug="ok-plan",
            set_fields={"expected_amount": Decimal("15.00")},
        )
    with pytest.raises(ConfigurationError, match="refund_due_by"):
        apply_subscription_directive_edit(
            valid_src,
            rel_file="subscriptions.bean",
            slug="ok-plan",
            set_fields={"expected_refund": Decimal("5.00")},
        )
    with pytest.raises(ConfigurationError, match="unknown subscription slug"):
        apply_subscription_directive_edit(
            valid_src,
            rel_file="subscriptions.bean",
            slug="missing",
            set_fields={"status": "canceled"},
        )

    # Adapter edit rollback restores exact original bytes on post-write load error.
    main = tmp_path / "main.bean"
    subs = tmp_path / "subscriptions.bean"
    main.write_text('option "operating_currency" "USD"\ninclude "subscriptions.bean"\n')
    subs.write_text(valid_src, encoding="utf-8")
    adapter = BeancountAdapter(main, ledger_root=tmp_path)
    from spendcomb.adapters.beancount_adapter import _load_beancount_uncached as real_load

    pre_res = real_load(main)
    with (
        patch(
            "spendcomb.adapters.beancount_adapter._load_beancount_uncached",
            side_effect=[pre_res, (pre_res[0], [object()], pre_res[2])],
        ),
        pytest.raises(LedgerRollbackError, match="rolled back"),
    ):
        adapter.edit_subscriptions_bean("ok-plan", set_fields={"status": "canceled"}, write=True)
    assert subs.read_text(encoding="utf-8") == valid_src

    # Adapter no-op edit leaves file untouched (and succeeds).
    assert (
        adapter.edit_subscriptions_bean("ok-plan", set_fields={"cadence": "monthly"}, write=True)
        == subs.resolve()
    )
    assert subs.read_text(encoding="utf-8") == valid_src

    # Adapter refuses spendcomb-detected.bean and missing file for edit.
    with pytest.raises(ConfigurationError, match="spendcomb-detected.bean"):
        adapter.edit_subscriptions_bean(
            "ok-plan",
            set_fields={"status": "canceled"},
            filename="spendcomb-detected.bean",
            write=True,
        )
    subs.unlink()
    with pytest.raises(ConfigurationError, match="unknown subscription slug"):
        adapter.edit_subscriptions_bean("ok-plan", set_fields={"status": "canceled"}, write=True)


@settings(max_examples=1000, deadline=None)
@given(
    use_crlf=st.booleans(),
    mixed_eol=st.booleans(),
    trailing_nl=st.booleans(),
    blank_lines=st.integers(min_value=0, max_value=2),
    indent=st.sampled_from(["  ", "    ", "\t"]),
    comment_indent=st.sampled_from(["  ", "      "]),
    noop_mode=st.booleans(),
    new_status=st.sampled_from(["active", "cancel_pending", "canceled"]),
    new_canceled=_DATES,
    add_comment=st.booleans(),
    keep_cleared=st.booleans(),
    has_trailing_dir=st.booleans(),
    prefix_comment=st.sampled_from(["", "; header note"]),
    new_refund=st.one_of(st.none(), st.sampled_from([Decimal("5.00"), Decimal("8.250")])),
)
def test_hypothesis_inplace_edit_preserves_unmodified_bytes(
    _roundtrip_dir: Path,
    use_crlf: bool,
    mixed_eol: bool,
    trailing_nl: bool,
    blank_lines: int,
    indent: str,
    comment_indent: str,
    noop_mode: bool,
    new_status: str,
    new_canceled: datetime.date,
    add_comment: bool,
    keep_cleared: bool,
    has_trailing_dir: bool,
    prefix_comment: str,
    new_refund: Decimal | None,
) -> None:
    from beancount import loader as bc_loader

    eol = "\r\n" if use_crlf else "\n"
    alt_eol = "\n" if use_crlf else "\r\n"
    comment_tail = "  ; keep me" if add_comment else ""
    other_path = _roundtrip_dir / "other.bean"
    if not other_path.exists():
        other_path.write_text("2026-01-01 open Expenses:Subs USD\n", encoding="utf-8")

    prefix_lines = [f"{prefix_comment}{eol}"] if prefix_comment else []
    prefix_lines.extend(
        [
            f'option "operating_currency" "USD"{alt_eol if mixed_eol else eol}',
            f'include "other.bean"{eol}',
            f"2026-01-01 open Liabilities:CardA USD{eol}",
            f'2026-11-01 custom "subscription" "ro-item" 11.00 USD{eol}',
            f'{indent}account: "Liabilities:CardA"{eol}',
            f'{indent}cadence: "monthly"{eol}',
            eol * blank_lines,
            f'2026-11-02 custom "spendcomb-subscription" "target" 14.99 USD{eol}',
            f'{indent}account: "Liabilities:CardA"{eol}',
            f'{indent}cadence: "monthly"{eol}',
            f"{comment_indent}; indented comment{eol}",
        ]
    )
    prefix = "".join(prefix_lines)
    status_line = f'{indent}status: "active"{comment_tail}{eol}'
    refund_line = f"{indent}expected_refund: 5.00 USD{eol}"
    due_eol = eol if (keep_cleared or has_trailing_dir or trailing_nl) else ""
    due_line = f"{indent}refund_due_by: 2026-12-20{due_eol}"
    cleared_eol = eol if (has_trailing_dir or trailing_nl) else ""
    cleared_line = f"{indent}refund_cleared_at: 2026-12-01{cleared_eol}" if keep_cleared else ""
    tail_eol = eol if trailing_nl else ""
    suffix = (
        f'2026-11-03 custom "spendcomb-subscription" "after" 4.00 USD{eol}'
        f'{indent}account: "Liabilities:CardA"{eol}'
        f'{indent}cadence: "annual"{tail_eol}'
        if has_trailing_dir
        else ""
    )
    original = prefix + status_line + refund_line + due_line + cleared_line + suffix

    if noop_mode:
        edited = apply_subscription_directive_edit(
            original,
            rel_file="subscriptions.bean",
            slug="target",
            set_fields={"status": "active", "expected_refund": Decimal("5.00")},
            clear_fields=() if keep_cleared else ("refund_cleared_at",),
        )
        assert edited == original
        return

    set_fields: dict[str, object] = {
        "status": new_status,
        "canceled_at": new_canceled,
    }
    if new_refund is not None:
        set_fields["expected_refund"] = new_refund
    clear_fields = ("refund_cleared_at",) if keep_cleared else ()
    edited = apply_subscription_directive_edit(
        original,
        rel_file="subscriptions.bean",
        slug="target",
        set_fields=set_fields,
        clear_fields=clear_fields,
    )
    subs_path = _roundtrip_dir / "subscriptions.bean"
    subs_path.write_text(edited, encoding="utf-8")
    _, errs, _ = bc_loader.load_file(str(subs_path))
    assert errs == []

    # Reconstruct exact expected bytes: every byte outside edited/cleared/inserted lines matches.
    exp_status = f'{indent}status: "{new_status}"{comment_tail}{eol}'
    exp_refund = (
        f"{indent}expected_refund: {format(new_refund, 'f')} USD{eol}"
        if new_refund is not None
        else refund_line
    )
    prev_has_eol = bool(due_eol)
    ins_eol = prev_has_eol and eol or eol
    at_eof = not has_trailing_dir
    ins_final_eol = "" if (at_eof and not trailing_nl) else (due_eol if prev_has_eol else eol)
    exp_due = f"{indent}refund_due_by: 2026-12-20{ins_eol}"
    exp_canceled = f"{indent}canceled_at: {new_canceled.isoformat()}{ins_final_eol}"
    expected = prefix + exp_status + exp_refund + exp_due + exp_canceled + suffix
    assert edited == expected


def test_pr70_review_regressions(tmp_path: Path) -> None:
    import os
    from unittest.mock import patch

    from spendcomb.adapters.beancount_adapter import _ledger_lock
    from spendcomb.adapters.beancount_adapter import _load_beancount_uncached as real_load
    from spendcomb.adapters.beancount_subscriptions import (
        _detect_eol,
        _is_single_line_directive_header,
    )
    from spendcomb.exceptions import LedgerRollbackError

    # Codex PRRT_kwDOWfeIgs7JAxeI: missing file still validates generated directive bytes.
    bad_rule = SubscriptionRule(
        slug="ok",
        merchant_match="ok",
        account="Liabilities:CardA",
        currency="USD",
        cadence="monthly",
        expected_amount=Decimal("5.00"),
    )
    with (
        patch(
            "spendcomb.adapters.beancount_subscriptions.format_subscription_directive",
            return_value="2026-12-01 * BROKEN\n",
        ),
        pytest.raises(ConfigurationError, match="syntax error"),
    ):
        append_subscription_directive_text(
            None,
            rel_file="subscriptions.bean",
            rule=bad_rule,
            directive_date=datetime.date(2026, 12, 1),
        )

    # Majority EOL detection on mixed LF/CRLF files.
    assert _detect_eol("; crlf\r\n" + "a\n" * 5) == "\n"
    assert _detect_eol("; lf\n" + "a\r\n" * 5) == "\r\n"
    assert _detect_eol("; tie\r\n; last\n") == "\n"
    assert _detect_eol("; tie\n; last\r\n") == "\r\n"
    assert _detect_eol("no-newline") == "\n"

    # Clear EOF-unterminated line + insert preserves missing trailing newline.
    eof_src = (
        '2026-12-01 custom "spendcomb-subscription" "s" 5.00 USD\n'
        '  account: "Liabilities:CardA"\n'
        '  cadence: "monthly"\n'
        "  refund_cleared_at: 2026-12-01"
    )
    eof_out = apply_subscription_directive_edit(
        eof_src,
        rel_file="subscriptions.bean",
        slug="s",
        set_fields={"canceled_at": datetime.date(2026, 12, 2)},
        clear_fields=("refund_cleared_at",),
    )
    assert eof_out.endswith("  canceled_at: 2026-12-02")
    assert not eof_out.endswith("\n")

    # _is_single_line_directive_header rejects custom "subscription" (not owned type).
    assert (
        _is_single_line_directive_header('2026-12-01 custom "subscription" "ro" 5.00 USD\n')
        is False
    )

    # Currency mismatch on expected_refund edit fails closed with file:line.
    usd_src = (
        '2026-12-01 custom "spendcomb-subscription" "u" 5.00 USD\n'
        '  account: "Liabilities:CardA"\n'
        '  cadence: "monthly"\n'
    )
    with pytest.raises(ConfigurationError, match=r"subscriptions\.bean:1.*currency EUR"):
        apply_subscription_directive_edit(
            usd_src,
            rel_file="subscriptions.bean",
            slug="u",
            set_fields={
                "expected_refund": "2.00 EUR",
                "refund_due_by": datetime.date(2026, 12, 15),
            },
        )

    # Read-only custom "subscription" refused even on no-op edit.
    ro_src = (
        '2026-12-01 custom "subscription" "ro" 5.00 USD\n'
        '  account: "Liabilities:CardA"\n'
        '  cadence: "monthly"\n'
    )
    with pytest.raises(ConfigurationError, match=r"subscriptions\.bean:1.*read-only"):
        apply_subscription_directive_edit(
            ro_src, rel_file="subscriptions.bean", slug="ro", set_fields={"cadence": "monthly"}
        )

    # Lock-free prepare_subscriptions_edit/append composable with _commit_bean_edits + rollback.
    root = tmp_path / "comp"
    root.mkdir()
    main = root / "main.bean"
    subs = root / "subscriptions.bean"
    det = root / "spendcomb-detected.bean"
    det.write_text("; gen\n", encoding="utf-8")
    main.write_text(
        'option "operating_currency" "USD"\ninclude "subscriptions.bean"\n', encoding="utf-8"
    )
    adapter = BeancountAdapter(main, ledger_root=root)

    # Append rollback unlinks newly created file when post-write validation fails.
    pre_missing = real_load(main, allow_missing_includes=(subs,))
    with (
        patch(
            "spendcomb.adapters.beancount_adapter._load_beancount_uncached",
            side_effect=[pre_missing, (pre_missing[0], [object()], pre_missing[2])],
        ),
        pytest.raises(LedgerRollbackError, match="rolled back"),
    ):
        adapter.append_subscription_bean(
            bad_rule, directive_date=datetime.date(2026, 12, 1), write=True
        )
    assert not subs.exists()

    # Successful append then duplicate refusal + composable prepare_subscriptions_edit.
    adapter.append_subscription_bean(
        bad_rule, directive_date=datetime.date(2026, 12, 1), write=True
    )
    with pytest.raises(ConfigurationError, match="duplicate subscription slug"):
        adapter.append_subscription_bean(
            bad_rule, directive_date=datetime.date(2026, 12, 2), write=True
        )
    with _ledger_lock(adapter.ledger_root):
        t_path, orig, upd = adapter.prepare_subscriptions_edit(
            "ok", set_fields={"status": "canceled", "canceled_at": datetime.date(2026, 12, 5)}
        )
        assert upd != orig
        pe, perr, popts = real_load(main)
        adapter._commit_bean_edits(
            [(t_path, upd)],
            pre_entries=pe,
            pre_errors=perr,
            pre_options=popts,
            expected_entry_count=len(pe),
        )
    assert 'status: "canceled"' in subs.read_text(encoding="utf-8")

    # Symlink, hard link, traversal, and generated-file refusals on edit & append.
    with pytest.raises(UnsafeEndpointError):
        adapter.edit_subscriptions_bean("ok", filename="../evil.bean", write=True)
    with pytest.raises(ConfigurationError, match="spendcomb-detected.bean"):
        adapter.append_subscription_bean(
            bad_rule,
            directive_date=datetime.date(2026, 12, 1),
            filename="spendcomb-detected.bean",
            write=True,
        )
    hl_dir = tmp_path / "hl2"
    hl_dir.mkdir()
    hl_main = hl_dir / "main.bean"
    hl_det = hl_dir / "spendcomb-detected.bean"
    hl_det.write_text("; gen\n", encoding="utf-8")
    hl_main.write_text('option "operating_currency" "USD"\n', encoding="utf-8")
    os.link(hl_det, hl_dir / "subscriptions.bean")
    hl_adapter = BeancountAdapter(hl_main, ledger_root=hl_dir)
    with pytest.raises(ConfigurationError, match="hard link"):
        hl_adapter.edit_subscriptions_bean("ok", set_fields={"status": "canceled"}, write=True)
    with pytest.raises(ConfigurationError, match="hard link"):
        hl_adapter.append_subscription_bean(
            bad_rule, directive_date=datetime.date(2026, 12, 1), write=True
        )
    sym_dir = tmp_path / "sym2"
    sym_dir.mkdir()
    sym_main = sym_dir / "main.bean"
    sym_main.write_text('option "operating_currency" "USD"\n', encoding="utf-8")
    (sym_dir / "subscriptions.bean").symlink_to(sym_main)
    sym_adapter = BeancountAdapter(sym_main, ledger_root=sym_dir)
    with pytest.raises(UnsafeEndpointError, match="symlink"):
        sym_adapter.edit_subscriptions_bean("ok", set_fields={"status": "canceled"}, write=True)
    with pytest.raises(UnsafeEndpointError, match="symlink"):
        sym_adapter.append_subscription_bean(
            bad_rule, directive_date=datetime.date(2026, 12, 1), write=True
        )

    # Codex PRRT_kwDOWfeIgs7JA0ou: Beancount 3.2.3 rejects unindented comments/blank lines
    # inside a directive, while indented ';' comments are valid and preserved across edits.
    unindented_src = (
        '2026-12-01 custom "spendcomb-subscription" "gap" 10.00 USD\n'
        '  account: "Liabilities:CardA"\n'
        "; unindented comment between metadata lines\n"
        '  cadence: "monthly"\n'
        '  status: "active"\n'
    )
    with pytest.raises(ConfigurationError, match="unexpected INDENT"):
        apply_subscription_directive_edit(
            unindented_src,
            rel_file="subscriptions.bean",
            slug="gap",
            set_fields={"status": "canceled"},
        )
    indented_src = (
        '2026-12-01 custom "spendcomb-subscription" "gap" 10.00 USD\n'
        '  account: "Liabilities:CardA"\n'
        "    ; deeply indented comment\n"
        '  cadence: "monthly"\n'
        '  status: "active"  ; keep trailing\n'
    )
    edited_gap = apply_subscription_directive_edit(
        indented_src,
        rel_file="subscriptions.bean",
        slug="gap",
        set_fields={"status": "canceled", "canceled_at": datetime.date(2026, 12, 5)},
    )
    assert edited_gap == (
        indented_src.replace('status: "active"', 'status: "canceled"')
        + "  canceled_at: 2026-12-05\n"
    )
    cleared_gap = apply_subscription_directive_edit(
        indented_src,
        rel_file="subscriptions.bean",
        slug="gap",
        clear_fields=("status",),
    )
    assert 'status: "active"' not in cleared_gap
    assert "    ; deeply indented comment\n" in cleared_gap
    from beancount.parser import parser as bc_parser

    assert bc_parser.parse_string(edited_gap)[1] == []
    assert bc_parser.parse_string(cleared_gap)[1] == []


def test_inplace_edit_with_real_included_file_zero_load_errors(tmp_path: Path) -> None:
    from beancount import loader as bc_loader

    (tmp_path / "other.bean").write_text("2026-01-01 open Expenses:Subs USD\n", encoding="utf-8")
    subs = tmp_path / "subscriptions.bean"
    original = (
        'option "operating_currency" "USD"\n'
        'include "other.bean"\n'
        '2026-11-02 custom "spendcomb-subscription" "target" 14.99 USD\n'
        '  account: "Liabilities:CardA"\n'
        '  cadence: "monthly"\n'
        '  status: "active"  ; note\n'
    )
    subs.write_text(original, encoding="utf-8")
    edited = apply_subscription_directive_edit(
        original,
        rel_file="subscriptions.bean",
        slug="target",
        set_fields={"status": "canceled", "canceled_at": datetime.date(2026, 12, 1)},
    )
    subs.write_text(edited, encoding="utf-8")
    _, errs, _ = bc_loader.load_file(str(subs))
    assert errs == []
