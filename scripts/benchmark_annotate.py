"""Repeatable benchmark for `spendcomb scan --annotate-ledger --write`.

Generates a fixed-seed synthetic Beancount ledger with 50,000 postings (25,000
two-posting expense transactions) and 200 findings, executes the locked
scan-and-annotate path, asserts exactly 2 uncached Beancount loads, and prints
elapsed wall-clock timing against the 10-second target.
"""

from __future__ import annotations

import datetime
import io
import json
import sys
import tempfile
import time
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from spendcomb import cli
from spendcomb.adapters import beancount_adapter

_TOTAL_TXS = 25_000  # 25,000 * 2 postings = 50,000 postings
_TARGET_FINDINGS = 200


def _generate_synthetic_ledger(path: Path) -> None:
    lines = [
        'option "operating_currency" "USD"\n',
        "2024-01-01 open Liabilities:CardA USD\n",
        "2024-01-01 open Expenses:General USD\n",
    ]
    start = datetime.date(2025, 1, 1)
    # 24,600 unique baseline transactions spread across days + 200 duplicate pairs = 25,000 txs.
    # Each same-day duplicate pair emits 1 `duplicate_charge` finding => 200 findings total.
    baseline_count = _TOTAL_TXS - (_TARGET_FINDINGS * 2)
    for idx in range(baseline_count):
        dt = start + datetime.timedelta(days=idx % 360)
        cents = 500 + (idx % 4500) + ((idx * 37) % 10) * 100
        amt = f"{cents // 100}.{cents % 100:02d}"
        lines.append(
            f'{dt.isoformat()} * "Vendor{idx:05d}" "Purchase {idx:05d}"\n'
            f"  Expenses:General  {amt} USD\n"
            f"  Liabilities:CardA  -{amt} USD\n"
        )
    dup_base = datetime.date(2026, 6, 1)
    for idx in range(_TARGET_FINDINGS):
        dt = dup_base + datetime.timedelta(days=idx % 30)
        amt = f"{20 + idx}.{(idx * 7) % 100:02d}"
        for copy in range(2):
            lines.append(
                f'{dt.isoformat()} * "DupMerchant{idx:03d}" "Charge {copy}"\n'
                f"  Expenses:General  {amt} USD\n"
                f"  Liabilities:CardA  -{amt} USD\n"
            )
    path.write_text("".join(lines), encoding="utf-8")


def main() -> int:
    """Generate a synthetic 50,000-posting ledger and measure --annotate-ledger --write."""
    real_load = beancount_adapter._load_beancount_uncached
    load_count = 0

    def _counting_load(
        main_path: Path, **kwargs: object
    ) -> tuple[list[object], list[object], dict[str, object]]:
        nonlocal load_count
        load_count += 1
        return real_load(main_path, **kwargs)  # type: ignore[arg-type]

    buf = io.StringIO()
    with tempfile.TemporaryDirectory() as tmp:
        ledger = Path(tmp) / "bench.bean"
        _generate_synthetic_ledger(ledger)
        t0 = time.perf_counter()
        with (
            patch.object(beancount_adapter, "_load_beancount_uncached", _counting_load),
            redirect_stdout(buf),
        ):
            rc = cli.main(
                [
                    "scan",
                    str(ledger),
                    "--lookback-days",
                    "90",
                    "--as-of",
                    "2026-07-01",
                    "--annotate-ledger",
                    "--write",
                    "--json",
                ]
            )
        elapsed_s = time.perf_counter() - t0
    if rc != 0:
        sys.stderr.write(f"Benchmark scan exited {rc}\n")
        return 1
    if load_count != 2:
        sys.stderr.write(f"Expected exactly 2 uncached loads, got {load_count}\n")
        return 1
    parsed = json.loads(buf.getvalue())
    sys.stdout.write(
        json.dumps(
            {
                "postings": _TOTAL_TXS * 2,
                "transactions": _TOTAL_TXS,
                "findings": len(parsed.get("findings", ())),
                "loads": load_count,
                "elapsed_s": round(elapsed_s, 3),
                "target_s": 10.0,
            },
            indent=2,
        )
        + "\n"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
