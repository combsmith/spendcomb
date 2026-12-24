"""Tests for optional PyOD ECOD multivariate outlier detector (base CI + ci-ml)."""

from __future__ import annotations

import datetime
import sys
import types
from decimal import Decimal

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
        # Flag highest amount row (last) and also a low-amount row (first) to test upward guard.
        self.labels_ = [1 if i in (0, len(rows) - 1) else 0 for i in range(len(rows))]
        self.decision_scores_ = [0.95 if lbl == 1 else 0.1 for lbl in self.labels_]
        return self


def _make_txs(count: int = 16) -> list[Transaction]:
    base = datetime.date(2026, 1, 1)
    txs: list[Transaction] = []
    for i in range(count - 1):
        amt = Decimal("10.00") if i == 0 else Decimal("25.00")
        txs.append(
            Transaction(
                tx_id=f"tx-{i}",
                posted_date=base + datetime.timedelta(days=i * 7),
                account="Liabilities:Card",
                payee="CloudHost",
                narration="Monthly usage",
                amount=amt,
                currency="USD",
            )
        )
    # Clear upward spike on last transaction
    txs.append(
        Transaction(
            tx_id="tx-spike",
            posted_date=base + datetime.timedelta(days=count * 7),
            account="Liabilities:Card",
            payee="CloudHost",
            narration="Runaway compute",
            amount=Decimal("420.00"),
            currency="USD",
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

    findings = detect_ml_outliers(txs, min_samples=12, model_factory=_FakeECOD)
    assert len(findings) == 1
    assert findings[0].rule_id == "ml_ecod_outlier"
    assert findings[0].severity == "low"
    assert findings[0].tx_id == "tx-spike"
    assert findings[0].score == Decimal("0.9500")


def test_ml_fit_default_ecod_missing_and_mocked(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "pyod", None)
    monkeypatch.setitem(sys.modules, "pyod.models", None)
    monkeypatch.setitem(sys.modules, "pyod.models.ecod", None)
    with pytest.raises(ConfigurationError):
        _fit_default_ecod([[1.0, 2.0, 3.0, 4.0]], 0.05)

    fake_np = types.ModuleType("numpy")
    fake_np.asarray = lambda rows, dtype=float: rows  # type: ignore[attr-defined]
    fake_pyod = types.ModuleType("pyod")
    fake_models = types.ModuleType("pyod.models")
    fake_ecod = types.ModuleType("pyod.models.ecod")
    fake_ecod.ECOD = _FakeECOD  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "numpy", fake_np)
    monkeypatch.setitem(sys.modules, "pyod", fake_pyod)
    monkeypatch.setitem(sys.modules, "pyod.models", fake_models)
    monkeypatch.setitem(sys.modules, "pyod.models.ecod", fake_ecod)

    labels, scores = _fit_default_ecod([[1.0, 1.0, 0.0, 7.0], [9.0, 1.0, 8.0, 7.0]], 0.1)
    assert labels == [1, 1]
    assert scores == [0.95, 0.95]


def test_ml_detector_real_pyod_ecod() -> None:
    pytest.importorskip("pyod")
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


def test_ml_fits_each_currency_separately() -> None:
    usd = _make_txs(8)
    jpy = [
        Transaction(
            tx_id=f"jpy-{i}",
            posted_date=datetime.date(2026, 1, 1) + datetime.timedelta(days=i),
            account="Liabilities:Card",
            payee="Ramen",
            narration="Lunch",
            amount=Decimal("1000"),
            currency="JPY",
        )
        for i in range(8)
    ]
    # Neither currency alone reaches min_samples=12, so the combined 16 rows must not fit.
    assert detect_ml_outliers(usd + jpy, min_samples=12, model_factory=_FakeECOD) == []
    seen: list[set[str]] = []

    class _Recorder(_FakeECOD):
        def fit(self, rows: list[list[float]]) -> _FakeECOD:
            seen.append({str(len(rows))})
            return super().fit(rows)

    detect_ml_outliers(usd + jpy, min_samples=8, model_factory=_Recorder)
    assert seen == [{"8"}, {"8"}]
