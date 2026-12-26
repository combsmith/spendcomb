"""Bean edits are rolled back when the state commit fails."""

from pathlib import Path
from unittest.mock import MagicMock

import pytest

from spendcomb.beancount_mutations import _commit_bean_then_state


def test_state_commit_failure_restores_bean(tmp_path: Path) -> None:
    snap = MagicMock()
    adapter = MagicMock()
    adapter._collect_snapshots.return_value = [(snap, "new")]
    target = tmp_path / "subscriptions.bean"

    def boom() -> None:
        raise OSError("replace failed")

    with pytest.raises(OSError):
        _commit_bean_then_state(
            adapter,
            [(target, "new")],
            boom,
            pre_entries=[],
            pre_errors=[],
            pre_options={},
        )
    adapter._commit_bean_edits.assert_called_once()
    adapter._restore_snapshots.assert_called_once_with([snap])


def test_state_commit_success_no_restore(tmp_path: Path) -> None:
    adapter = MagicMock()
    adapter._collect_snapshots.return_value = [(MagicMock(), "new")]
    _commit_bean_then_state(
        adapter,
        [(tmp_path / "a.bean", "new")],
        lambda: None,
        pre_entries=[],
        pre_errors=[],
        pre_options={},
    )
    adapter._restore_snapshots.assert_not_called()
