"""Tests for optional scikit-learn/scipy ECOD multivariate outlier detector."""

from __future__ import annotations

import datetime
import sys
import types
from decimal import Decimal
from typing import Any

import pytest

from spendcomb.config import SpendCombConfig
from spendcomb.detectors.ml import _fit_default_ecod, detect_ml_outliers
from spendcomb.engine import run_scan
from spendcomb.exceptions import ConfigurationError
from spendcomb.models import Transaction


class _FakeECOD:
    """Deterministic ECOD stand-in verifying feature matrix shape and upward filtering."""

    def __init__(self, contamination: float = 0.05) -> None:
        self.contamination = contamination
        self.labels_: list[int] = []
        self.decision_scores_: list[float] = []
        self.seen_rows: list[list[float]] = []

    def fit(self, rows: list[list[float]]) -> _FakeECOD:
        self.seen_rows = rows
        self.labels_ = [1 if i in (0, len(rows) - 1) else 0 for i in range(len(rows))]
        self.decision_scores_ = [0.95 if lbl == 1 else 0.1 for lbl in self.labels_]
        return self


def _make_txs(count: int = 16, *, currency: str = "USD", prefix: str = "tx") -> list[Transaction]:
    base = datetime.date(2026, 1, 1)
    txs: list[Transaction] = []
    for i in range(count - 1):
        amt = Decimal("10.00") if i == 0 else Decimal("25.00")
        txs.append(
            Transaction(
                tx_id=f"{prefix}-{i}",
                posted_date=base + datetime.timedelta(days=i * 7),
                account="Liabilities:Card",
                payee="CloudHost",
                narration="Monthly usage",
                amount=amt,
                currency=currency,
            )
        )
    txs.append(
        Transaction(
            tx_id=f"{prefix}-spike",
            posted_date=base + datetime.timedelta(days=count * 7),
            account="Liabilities:Card",
            payee="CloudHost",
            narration="Runaway compute",
            amount=Decimal("420.00"),
            currency=currency,
        )
    )
    return txs


def test_ml_detector_with_fake_ecod_and_min_samples() -> None:
    txs = _make_txs(16)
    with pytest.raises(ConfigurationError):
        detect_ml_outliers(txs, min_samples=1, model_factory=_FakeECOD)
    with pytest.raises(ConfigurationError):
        detect_ml_outliers(txs, contamination=0.8, model_factory=_FakeECOD)
    assert detect_ml_outliers(txs[:5], min_samples=12, model_factory=_FakeECOD) == []

    seen_models: list[_FakeECOD] = []

    def _factory(c: float) -> _FakeECOD:
        model = _FakeECOD(c)
        seen_models.append(model)
        return model

    findings = detect_ml_outliers(txs, min_samples=12, model_factory=_factory)
    assert len(findings) == 1
    assert len(seen_models) == 1
    assert all(len(row) == 4 for row in seen_models[0].seen_rows)
    assert findings[0].rule_id == "ml_ecod_outlier"
    assert findings[0].severity == "low"
    assert findings[0].tx_id == "tx-spike"
    assert findings[0].score == Decimal("0.9500")


def test_ml_detector_partitions_by_currency() -> None:
    usd_txs = _make_txs(14, currency="USD", prefix="usd")
    jpy_txs = [
        Transaction(
            tx_id=f"jpy-{i}",
            posted_date=datetime.date(2026, 1, 1) + datetime.timedelta(days=i * 7),
            account="Liabilities:Card",
            payee="TokyoTransit",
            narration="Rail fare",
            amount=Decimal("50000"),
            currency="JPY",
        )
        for i in range(6)
    ]
    combined = detect_ml_outliers([*usd_txs, *jpy_txs], min_samples=12, model_factory=_FakeECOD)
    only_usd = detect_ml_outliers(usd_txs, min_samples=12, model_factory=_FakeECOD)
    assert combined == only_usd
    assert all(f.currency == "USD" for f in combined)
    assert (
        detect_ml_outliers([*usd_txs[:6], *jpy_txs], min_samples=12, model_factory=_FakeECOD) == []
    )


def test_ml_fit_default_ecod_missing_dependency(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "sklearn", None)
    monkeypatch.setitem(sys.modules, "scipy", None)
    monkeypatch.setitem(sys.modules, "scipy.stats", None)
    with pytest.raises(ConfigurationError):
        _fit_default_ecod([[1.0, 2.0, 3.0, 4.0]], 0.05)


class _FakeVec:
    def __init__(self, vals: list[Any]) -> None:
        self._v = vals

    def __getitem__(self, key: Any) -> Any:
        if isinstance(key, tuple):
            return _FakeVec([row[key[1]] for row in self._v])
        return self._v[key]

    def __setitem__(self, key: Any, value: Any) -> None:
        if isinstance(key, tuple):
            for i, v in enumerate(value):
                self._v[i][key[1]] = float(v)
        else:
            self._v[key] = value

    def __neg__(self) -> _FakeVec:
        return _FakeVec([-float(x) for x in self._v])

    def __truediv__(self, other: float) -> _FakeVec:
        return _FakeVec([float(x) / other for x in self._v])

    def __lt__(self, other: float) -> _FakeVec:
        return _FakeVec([float(x) < other for x in self._v])

    @property
    def shape(self) -> tuple[int, int]:
        return (len(self._v), len(self._v[0]))

    def sum(self, axis: int = 0) -> _FakeVec:
        return _FakeVec([sum(r) for r in self._v])

    def __iter__(self) -> Any:
        return iter(self._v)


def test_ml_fit_default_ecod_mocked_numpy_scipy(monkeypatch: pytest.MonkeyPatch) -> None:
    fake_np = types.ModuleType("numpy")
    fake_np.asarray = lambda rows, dtype=float: _FakeVec([list(r) for r in rows])  # type: ignore[attr-defined]
    fake_np.empty_like = lambda m: _FakeVec([[0.0] * m.shape[1] for _ in range(m.shape[0])])  # type: ignore[attr-defined]
    fake_np.zeros = lambda n, dtype=float: _FakeVec([0.0] * n)  # type: ignore[attr-defined]
    fake_np.log = lambda xs: _FakeVec([-0.1 * float(x) for x in xs])  # type: ignore[attr-defined]
    fake_np.ptp = lambda xs: max(xs._v) - min(xs._v)  # type: ignore[attr-defined]
    fake_np.where = lambda cond, a, b: _FakeVec(  # type: ignore[attr-defined]
        [
            [a._v[i][j] if c else b._v[i][j] for j, c in enumerate(cond._v)]
            for i in range(a.shape[0])
        ]
    )
    fake_np.maximum = lambda a, b: _FakeVec([max(x, y) for x, y in zip(a._v, b._v, strict=True)])  # type: ignore[attr-defined]
    fake_np.quantile = lambda a, q: sorted(a._v)[int((len(a._v) - 1) * q)]  # type: ignore[attr-defined]

    fake_sklearn = types.ModuleType("sklearn")
    fake_scipy = types.ModuleType("scipy")
    fake_stats = types.ModuleType("scipy.stats")
    fake_stats.rankdata = lambda col, method="max": _FakeVec(
        [float(i + 1) for i in range(len(col._v))]
    )  # type: ignore[attr-defined]
    fake_stats.skew = lambda col: 0.5  # type: ignore[attr-defined]

    monkeypatch.setitem(sys.modules, "numpy", fake_np)
    monkeypatch.setitem(sys.modules, "sklearn", fake_sklearn)
    monkeypatch.setitem(sys.modules, "scipy", fake_scipy)
    monkeypatch.setitem(sys.modules, "scipy.stats", fake_stats)

    labels, scores = _fit_default_ecod([[1.0, 1.0], [2.0, 3.0], [5.0, 9.0]], 0.34)
    assert len(labels) == 3
    assert len(scores) == 3


def test_ml_detector_real_sklearn_scipy_ecod() -> None:
    pytest.importorskip("sklearn")
    from sklearn.ensemble import IsolationForest  # type: ignore[import-not-found]

    base = datetime.date(2026, 1, 1)
    txs: list[Transaction] = [
        Transaction(
            tx_id=f"rtx-{i}",
            posted_date=base + datetime.timedelta(days=i * 7 + (i % 3)),
            account="Liabilities:Card",
            payee="CloudHost",
            narration="Weekly usage",
            amount=Decimal(f"{22 + (i % 5)}.{(i * 17) % 100:02d}"),
            currency="USD",
        )
        for i in range(30)
    ]
    txs.append(
        Transaction(
            tx_id="tx-spike",
            posted_date=base + datetime.timedelta(days=31 * 7),
            account="Liabilities:Card",
            payee="CloudHost",
            narration="Runaway compute",
            amount=Decimal("420.00"),
            currency="USD",
        )
    )
    findings = detect_ml_outliers(txs, min_samples=12, contamination=0.1)
    assert any(f.tx_id == "tx-spike" and f.rule_id == "ml_ecod_outlier" for f in findings)

    res = run_scan(txs, config=SpendCombConfig(enable_ml=True, ml_min_samples=12))
    assert any(f.tx_id == "tx-spike" and f.rule_id == "ml_ecod_outlier" for f in res.findings)

    iso_findings = detect_ml_outliers(
        txs,
        min_samples=12,
        contamination=0.1,
        model_factory=lambda c: IsolationForest(contamination=c, random_state=42),
    )
    assert any(f.tx_id == "tx-spike" for f in iso_findings)


def test_ml_issue54_baseline_and_non_finite_scores() -> None:
    base = datetime.date(2026, 1, 1)
    # Normal baseline at CloudHost ($25) + 6 prior confirmed-fraud spikes ($500)
    # Without verdict filtering, merchant median would be $500 and suppress new-spike ($400).
    txs: list[Transaction] = [
        Transaction(
            tx_id=f"legit-{i}",
            posted_date=base + datetime.timedelta(days=i * 7),
            account="Liabilities:Card",
            payee="CloudHost",
            narration="Monthly",
            amount=Decimal("25.00"),
            currency="USD",
        )
        for i in range(5)
    ]
    for i in range(6):
        txs.append(
            Transaction(
                tx_id=f"prior-fraud-{i}",
                posted_date=base + datetime.timedelta(days=(5 + i) * 7),
                account="Liabilities:Card",
                payee="CloudHost",
                narration="Prior fraud",
                amount=Decimal("500.00"),
                currency="USD",
                verdict="fraud",
            )
        )
    # Subsequent spike ($400 < $500) must NOT be suppressed by fraud charges poisoning median
    txs.append(
        Transaction(
            tx_id="new-spike",
            posted_date=base + datetime.timedelta(days=90),
            account="Liabilities:Card",
            payee="CloudHost",
            narration="New fraud",
            amount=Decimal("400.00"),
            currency="USD",
        )
    )
    # Two equal anomalous charges at a brand-new merchant must NOT self-suppress
    for i in range(2):
        txs.append(
            Transaction(
                tx_id=f"new-merch-{i}",
                posted_date=base + datetime.timedelta(days=80 + i),
                account="Liabilities:Card",
                payee="OneOffShop",
                narration="High charge",
                amount=Decimal("999.00"),
                currency="USD",
            )
        )

    class _FlagAllECOD:
        def __init__(self, contamination: float = 0.05) -> None:
            self.labels_: list[int] = []
            self.decision_scores_: list[float] = []

        def fit(self, rows: list[list[float]]) -> _FlagAllECOD:
            self.labels_ = [1] * len(rows)
            self.decision_scores_ = [0.9] * len(rows)
            return self

    findings = detect_ml_outliers(txs, min_samples=5, model_factory=_FlagAllECOD)
    flagged_ids = {f.tx_id for f in findings}
    assert "new-spike" in flagged_ids
    assert "new-merch-0" in flagged_ids
    assert "new-merch-1" in flagged_ids

    # Non-finite scores (NaN / Inf) from custom model_factory are skipped safely
    class _NonFiniteECOD:
        def __init__(self, contamination: float = 0.05) -> None:
            self.labels_: list[int] = []
            self.decision_scores_: list[float] = []

        def fit(self, rows: list[list[float]]) -> _NonFiniteECOD:
            self.labels_ = [1] * len(rows)
            self.decision_scores_ = [
                float("nan") if i % 2 == 0 else float("inf") for i in range(len(rows))
            ]
            return self

    assert detect_ml_outliers(txs, min_samples=5, model_factory=_NonFiniteECOD) == []


def test_ml_issue54_review_regressions() -> None:
    import math
    import time

    base = datetime.date(2026, 1, 1)
    # 1. Non-baseline fraud burst gaps (1d) must NOT poison overall gap imputation (30.0d)
    txs: list[Transaction] = [
        Transaction(
            tx_id="legit-a",
            posted_date=base,
            account="Liabilities:Card",
            payee="CloudHost",
            narration="m1",
            amount=Decimal("25.00"),
            currency="USD",
        ),
        Transaction(
            tx_id="legit-b",
            posted_date=base + datetime.timedelta(days=30),
            account="Liabilities:Card",
            payee="CloudHost",
            narration="m2",
            amount=Decimal("25.00"),
            currency="USD",
        ),
    ]
    for i in range(5):
        txs.append(
            Transaction(
                tx_id=f"fraud-burst-{i}",
                posted_date=base + datetime.timedelta(days=31 + i),
                account="Liabilities:Card",
                payee="CloudHost",
                narration="burst",
                amount=Decimal("500.00"),
                currency="USD",
                verdict="fraud",
            )
        )
    # Single-charge new merchant gets overall=30.0, fallback median=25.00, Decimal diff
    txs.append(
        Transaction(
            tx_id="solo-new",
            posted_date=base + datetime.timedelta(days=60),
            account="Liabilities:Card",
            payee="SoloShop",
            narration="spike",
            amount=Decimal("40.10"),
            currency="USD",
        )
    )

    captured_rows: list[list[float]] = []

    class _CaptureECOD:
        def __init__(self, contamination: float = 0.05) -> None:
            self.labels_: list[int] = []
            self.decision_scores_: list[float] = []

        def fit(self, rows: list[list[float]]) -> _CaptureECOD:
            captured_rows.extend(rows)
            self.labels_ = [1] * len(rows)
            self.decision_scores_ = [0.75] * len(rows)
            return self

    findings = detect_ml_outliers(txs, min_samples=3, model_factory=_CaptureECOD)
    # solo-new is the last chronological tx
    solo_row = captured_rows[-1]
    assert solo_row[1] == pytest.approx(math.log1p(0.0))
    assert solo_row[2] == pytest.approx(math.log1p(float(Decimal("40.10") - Decimal("25.00"))))
    assert solo_row[3] == pytest.approx(30.0)
    solo_f = next(f for f in findings if f.tx_id == "solo-new")
    assert "currency baseline median 25.00" in solo_f.detail

    # 2. All-fraud partition (baseline_all empty) works without crashing
    all_fraud = [
        Transaction(
            tx_id=f"af-{i}",
            posted_date=base + datetime.timedelta(days=i),
            account="Liabilities:Card",
            payee=f"Fraud{i}",
            narration="f",
            amount=Decimal("100.00"),
            currency="USD",
            verdict="fraud",
        )
        for i in range(4)
    ]
    assert len(detect_ml_outliers(all_fraud, min_samples=2, model_factory=_CaptureECOD)) == 4

    # 3. Huge finite score (1e30) does not raise InvalidOperation in .quantize()
    class _HugeScoreECOD:
        def __init__(self, contamination: float = 0.05) -> None:
            self.labels_: list[int] = []
            self.decision_scores_: list[float] = []

        def fit(self, rows: list[list[float]]) -> _HugeScoreECOD:
            self.labels_ = [1] * len(rows)
            self.decision_scores_ = [1e30] * len(rows)
            return self

    assert detect_ml_outliers(txs, min_samples=3, model_factory=_HugeScoreECOD) == []

    # 4. O(n log n) pre-sorted leave-one-out median stays fast on 2,000 distinct merchants
    many = [
        Transaction(
            tx_id=f"m-{i}",
            posted_date=base + datetime.timedelta(days=i % 365),
            account="Liabilities:Card",
            payee=f"Merchant{i}",
            narration="one-off",
            amount=Decimal(f"{10 + (i % 50)}.00"),
            currency="USD",
        )
        for i in range(2000)
    ]
    t0 = time.monotonic()
    detect_ml_outliers(many, min_samples=10, model_factory=_FakeECOD)
    assert time.monotonic() - t0 < 1.5
