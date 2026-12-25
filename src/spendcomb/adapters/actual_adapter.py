"""Read-only Actual Budget SQLite and zip-backup adapter."""

from __future__ import annotations

import datetime
import os
import sqlite3
import tempfile
import zipfile
from decimal import Decimal
from pathlib import Path

from spendcomb._safe_io import max_archive_bytes, reject_symlink_ancestors
from spendcomb.exceptions import ConfigurationError, InputLimitError, SpendCombError
from spendcomb.models import Transaction, VerdictRecord
from spendcomb.sanitizers import clean_text

_ACTUAL_QUERY_BASE = """
SELECT
    t.id,
    t.date,
    t.amount,
    COALESCE(a.name, t.acct, 'Actual:Default') AS account_name,
    COALESCE(p.name, t.imported_description, '') AS payee_name,
    COALESCE(t.notes, '') AS notes,
    COALESCE(t.cleared, 1) AS cleared
FROM transactions t
LEFT JOIN accounts a ON t.acct = a.id
LEFT JOIN payees p ON t.description = p.id
WHERE COALESCE(t.tombstone, 0) = 0
  AND COALESCE(t.is_parent, 0) = 0
  AND t.date IS NOT NULL
  AND t.amount IS NOT NULL
  AND t.transferred_id IS NULL
  AND (p.transfer_acct IS NULL)
ORDER BY t.date, t.id
"""

_ACTUAL_QUERY_WITH_PARENT = """
SELECT
    t.id,
    t.date,
    t.amount,
    COALESCE(a.name, t.acct, 'Actual:Default') AS account_name,
    COALESCE(
        p.name,
        CASE WHEN pp.transfer_acct IS NULL AND parent.transferred_id IS NULL THEN pp.name END,
        t.imported_description,
        ''
    ) AS payee_name,
    COALESCE(t.notes, '') AS notes,
    COALESCE(t.cleared, 1) AS cleared
FROM transactions t
LEFT JOIN accounts a ON t.acct = a.id
LEFT JOIN payees p ON t.description = p.id
LEFT JOIN transactions parent ON t.parent_id = parent.id AND COALESCE(parent.tombstone, 0) = 0
LEFT JOIN payees pp ON parent.description = pp.id
WHERE COALESCE(t.tombstone, 0) = 0
  AND COALESCE(t.is_parent, 0) = 0
  AND t.date IS NOT NULL
  AND t.amount IS NOT NULL
  AND t.transferred_id IS NULL
  AND (p.transfer_acct IS NULL)
  AND (parent.id IS NULL OR (parent.transferred_id IS NULL AND pp.transfer_acct IS NULL))
ORDER BY t.date, t.id
"""


def _validate_zip_member_name(name: str) -> None:
    if name.startswith("/") or name.startswith("\\") or ".." in Path(name).parts:
        raise InputLimitError(f"Unsafe path in Actual backup archive: {name!r}")


def _extract_db_from_zip(zip_path: Path, dest_dir: Path) -> Path:
    cap = max_archive_bytes()
    with zipfile.ZipFile(zip_path, "r") as zf:
        target_info: zipfile.ZipInfo | None = None
        for info in zf.infolist():
            _validate_zip_member_name(info.filename)
            if Path(info.filename).name == "db.sqlite":
                target_info = info
                break
        if target_info is None:
            raise ConfigurationError(f"No db.sqlite found inside Actual archive {zip_path}")
        if target_info.file_size > cap:
            raise InputLimitError(
                f"Actual db.sqlite exceeds {cap} bytes (SPENDCOMB_MAX_ARCHIVE_BYTES)"
            )
        out_path = dest_dir / "db.sqlite"
        total = 0
        with zf.open(target_info, "r") as src, open(out_path, "wb") as dst:
            while True:
                chunk = src.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > cap:
                    raise InputLimitError(
                        f"Actual db.sqlite stream exceeds {cap} bytes (SPENDCOMB_MAX_ARCHIVE_BYTES)"
                    )
                dst.write(chunk)
        os.chmod(out_path, 0o600)
        return out_path


def _parse_actual_date(raw: int | str) -> datetime.date:
    digits = str(raw).strip()
    if len(digits) == 8 and digits.isdigit():
        return datetime.date(int(digits[0:4]), int(digits[4:6]), int(digits[6:8]))
    return datetime.date.fromisoformat(digits[:10])


def _read_sqlite(db_path: Path, currency: str) -> list[Transaction]:
    checked_db = reject_symlink_ancestors(db_path)
    uri = f"{checked_db.resolve().as_uri()}?mode=ro"
    try:
        conn = sqlite3.connect(uri, uri=True)
        try:
            conn.execute("PRAGMA trusted_schema = OFF")
            conn.execute("PRAGMA query_only = ON")
            cols = {row[1] for row in conn.execute("PRAGMA table_info(transactions)").fetchall()}
            query = _ACTUAL_QUERY_WITH_PARENT if "parent_id" in cols else _ACTUAL_QUERY_BASE
            rows = conn.execute(query).fetchall()
        finally:
            conn.close()
    except (sqlite3.Error, OSError) as exc:
        raise ConfigurationError(
            f"Failed reading Actual SQLite database {checked_db}: {exc}"
        ) from exc

    out: list[Transaction] = []
    for row_id, raw_date, raw_amount, acct_name, payee_name, notes, cleared in rows:
        try:
            posted_date = _parse_actual_date(raw_date)
            # Actual stores integer minor units (negative = outflow).
            amount = -Decimal(int(raw_amount)) / Decimal(100)
            cleared_int = int(cleared)
        except (ValueError, TypeError) as exc:
            raise ConfigurationError(f"Malformed Actual row {row_id!r}: {exc}") from exc
        payee = clean_text(str(payee_name))
        narration = clean_text(str(notes)) or payee
        out.append(
            Transaction(
                tx_id=f"actual-{row_id}",
                posted_date=posted_date,
                account=clean_text(str(acct_name)),
                payee=payee or narration or "Unknown",
                narration=narration,
                amount=amount.quantize(Decimal("0.01")),
                currency=currency.upper(),
                status="posted" if cleared_int != 0 else "pending",
                adapter="actual",
            )
        )
    return out


def load_actual_transactions(path: Path, *, currency: str = "USD") -> list[Transaction]:
    """Load transactions read-only from Actual Budget db.sqlite, directory, or .zip backup."""
    checked = reject_symlink_ancestors(path)
    if checked.is_dir():
        db_file = reject_symlink_ancestors(checked / "db.sqlite")
        if not db_file.is_file():
            raise ConfigurationError(f"Directory does not contain db.sqlite: {checked}")
        return _read_sqlite(db_file, currency)
    if checked.suffix.lower() == ".zip":
        try:
            with tempfile.TemporaryDirectory(prefix="spendcomb-actual-") as tmp:
                os.chmod(tmp, 0o700)
                extracted = _extract_db_from_zip(checked, Path(tmp))
                return _read_sqlite(extracted, currency)
        except SpendCombError:
            raise
        except (zipfile.BadZipFile, OSError, ValueError, RuntimeError, NotImplementedError) as exc:
            raise ConfigurationError(f"Invalid Actual backup archive {checked}: {exc}") from exc
    return _read_sqlite(checked, currency)


class ActualAdapter:
    """Read-only LedgerAdapter for Actual Budget backups and SQLite databases."""

    name = "actual"

    def __init__(self, path: Path, *, currency: str = "USD") -> None:
        self.path = path
        self.currency = currency

    def load_transactions(self) -> list[Transaction]:
        """Load non-tombstoned, non-transfer transactions read-only."""
        return load_actual_transactions(self.path, currency=self.currency)

    def apply_verdict(self, verdict: VerdictRecord, *, write: bool = False) -> bool:
        """Actual Budget is read-only; verdicts persist in state.yaml instead."""
        return False
