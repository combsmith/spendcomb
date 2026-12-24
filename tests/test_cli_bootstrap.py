"""Bootstrap smoke tests for spendcomb package, CLI, MCP, and exception hierarchy."""

from __future__ import annotations

import pytest

from spendcomb import __version__, cli, mcp_server
from spendcomb.exceptions import (
    ConfigurationError,
    InputLimitError,
    LedgerRollbackError,
    SpendCombError,
    UnsafeEndpointError,
)


def test_version_and_exceptions() -> None:
    assert __version__ == "0.1.0"
    for exc_cls in (
        ConfigurationError,
        InputLimitError,
        LedgerRollbackError,
        UnsafeEndpointError,
    ):
        assert issubclass(exc_cls, SpendCombError)


def test_cli_runs_and_reports_version(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main([]) == 0
    assert "SpendComb 0.1.0" in capsys.readouterr().out
    with pytest.raises(SystemExit) as exc:
        cli.main(["--version"])
    assert exc.value.code == 0
    assert "spendcomb 0.1.0" in capsys.readouterr().out


def test_mcp_bootstrap_sandbox_flag() -> None:
    assert mcp_server.main(["--sandbox"]) == 0
