"""Deterministic 100% synthetic household dataset for demos, tests, and --sandbox."""

from __future__ import annotations

import datetime
from decimal import Decimal

from spendcomb.models import SubscriptionRule, Transaction
from spendcomb.state import StateStore


def _monthly_dates(start: datetime.date, count: int) -> list[datetime.date]:
    dates: list[datetime.date] = []
    year = start.year
    month = start.month
    for _ in range(count):
        dates.append(datetime.date(year, month, min(start.day, 28)))
        month += 1
        if month > 12:
            month = 1
            year += 1
    return dates


def sandbox_dataset() -> tuple[list[Transaction], StateStore, datetime.date]:
    """Build a deterministic 18-month synthetic multi-card dataset covering every detector."""
    txs: list[Transaction] = []
    counter = 0

    def add(
        dt: datetime.date,
        account: str,
        payee: str,
        amount: str,
        *,
        currency: str = "USD",
        narration: str = "",
        status: str = "posted",
        pending_tx_id: str | None = None,
    ) -> str:
        nonlocal counter
        counter += 1
        tid = f"TX-{counter:04d}"
        txs.append(
            Transaction(
                tx_id=tid,
                posted_date=dt,
                account=account,
                payee=payee,
                narration=narration or payee,
                amount=Decimal(amount),
                currency=currency,
                status="pending" if status == "pending" else "posted",
                adapter="sandbox",
                pending_tx_id=pending_tx_id,
            )
        )
        return tid

    # 1. Steady tax-jitter subscription (must NOT trigger false price hike or MAD outlier)
    jitter = ["14.99", "14.99", "15.01", "14.99", "15.00", "14.99"] * 3
    for dt, amt in zip(_monthly_dates(datetime.date(2025, 7, 5), 18), jitter, strict=True):
        add(dt, "Liabilities:CardA", "StreamFlix", amt)

    # 2. Price hike (jump from $19.99 to $29.99)
    for idx, dt in enumerate(_monthly_dates(datetime.date(2025, 7, 10), 18)):
        add(dt, "Liabilities:CardA", "CloudSuite Pro", "29.99" if idx == 17 else "19.99")

    # 3. Overlapping subscription across two cards (CardA + CardB)
    for dt in _monthly_dates(datetime.date(2026, 6, 12), 6):
        add(dt, "Liabilities:CardA", "AudioBooks Plus", "14.95")
        add(dt, "Liabilities:CardB", "AudioBooks Plus", "14.95")

    # 4. Weekly subscription (must NOT trigger duplicate_charge)
    d = datetime.date(2026, 10, 1)
    for _ in range(10):
        add(d, "Assets:Checking", "MealBox Weekly", "79.00")
        d += datetime.timedelta(days=7)

    # 5. Trial converted to paid
    add(datetime.date(2026, 11, 2), "Liabilities:CardB", "DesignSpark", "1.00")
    add(datetime.date(2026, 11, 16), "Liabilities:CardB", "DesignSpark", "49.00")

    # 6. Zombie renewal & overdue refund after cancel
    add(datetime.date(2026, 10, 15), "Liabilities:CardA", "OldGymClub", "35.00")
    add(datetime.date(2026, 12, 15), "Liabilities:CardA", "OldGymClub", "35.00")

    # 7. Same-day duplicate charge
    add(datetime.date(2026, 12, 3), "Liabilities:CardA", "CoffeeCorner", "6.50")
    add(datetime.date(2026, 12, 3), "Liabilities:CardA", "CoffeeCorner", "6.50")

    # 8. Variable merchant + MAD outlier
    for idx in range(6):
        add(
            datetime.date(2026, 7 + idx, 8),
            "Liabilities:CardA",
            "GreenGrocer",
            ["112.00", "118.50", "105.25", "121.40", "115.00", "640.00"][idx],
        )

    # 9. Dormant card sudden activity + first-time high charge
    add(datetime.date(2026, 12, 10), "Liabilities:DormantCard", "UnknownGadgets", "420.00")

    # 10. Linked pending-to-posted tip shift (must NOT trigger duplicate_charge)
    pend_id = add(
        datetime.date(2026, 12, 11),
        "Liabilities:CardA",
        "BistroOne",
        "50.00",
        status="pending",
    )
    add(
        datetime.date(2026, 12, 12),
        "Liabilities:CardA",
        "BistroOne",
        "60.00",
        pending_tx_id=pend_id,
    )

    store = StateStore(
        subscriptions={
            "oldgymclub": SubscriptionRule(
                slug="oldgymclub",
                merchant_match="oldgymclub",
                account="Liabilities:CardA",
                currency="USD",
                cadence="monthly",
                expected_amount=Decimal("35.00"),
                status="canceled",
                canceled_at=datetime.date(2026, 11, 1),
                expected_refund=Decimal("35.00"),
                refund_due_by=datetime.date(2026, 11, 20),
            )
        }
    )
    return txs, store, datetime.date(2026, 12, 23)
