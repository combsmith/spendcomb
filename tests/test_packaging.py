"""Tests for PEP 639 pyproject.toml metadata and scripts/pypi_onboard.py."""

from __future__ import annotations

import io
import json
import tomllib
import urllib.error
from pathlib import Path
from unittest.mock import patch

import pytest
from packaging.requirements import Requirement
from packaging.version import Version

import spendcomb
from scripts.pypi_onboard import (
    PACKAGE_NAME,
    check_build_tools,
    check_pypi_status,
    get_package_version,
    main,
    should_release_version,
)

ROOT = Path(__file__).resolve().parent.parent
PYPROJECT_PATH = ROOT / "pyproject.toml"


def test_pyproject_metadata_and_urls() -> None:
    data = tomllib.loads(PYPROJECT_PATH.read_text(encoding="utf-8"))
    reqs = {Requirement(r).name.lower(): Requirement(r) for r in data["build-system"]["requires"]}
    assert "setuptools" in reqs
    min_specs = [s for s in reqs["setuptools"].specifier if s.operator in (">=", "==")]
    assert any(Version(s.version) >= Version("77.0") for s in min_specs)
    project = data["project"]
    assert project["name"] == "spendcomb"
    assert project["license"] == "MIT"
    assert project["dependencies"] == ["pyyaml>=6.0"]
    assert "License :: OSI Approved :: MIT License" not in project["classifiers"]

    opt = project["optional-dependencies"]
    for extra in (
        "actual",
        "beancount",
        "fava",
        "mcp",
        "ml",
        "test",
        "build",
        "mutation",
        "dev",
        "all",
    ):
        assert extra in opt
    assert opt["actual"] == []
    assert set(opt["all"]) == (
        set(opt["beancount"]) | set(opt["fava"]) | set(opt["mcp"]) | set(opt["ml"])
    )

    urls = project["urls"]
    assert urls["Homepage"] == "https://spendcomb.combsmith.com"
    assert urls["Commercial Support"] == "https://combsmith.com"
    assert urls["Repository"] == "https://github.com/combsmith/spendcomb.git"


def test_pypi_onboard_helpers() -> None:
    assert PACKAGE_NAME == "spendcomb"
    version = get_package_version(PYPROJECT_PATH)
    assert version == "0.1.0"
    assert spendcomb.__version__ == version
    assert should_release_version("0.0.1", set()) is False
    assert should_release_version("0.1.0", set()) is True
    assert should_release_version("0.1.0", {"v0.1.0"}) is False


def test_check_build_tools_uses_find_spec() -> None:
    with patch("scripts.pypi_onboard.importlib.util.find_spec", return_value=object()):
        assert check_build_tools() == []
    with patch(
        "scripts.pypi_onboard.importlib.util.find_spec",
        side_effect=lambda name: None if name == "twine" else object(),
    ):
        assert check_build_tools() == ["twine"]


def test_check_pypi_status_branches() -> None:
    class _FakeResp:
        def __init__(self, body: bytes) -> None:
            self._body = body

        def __enter__(self) -> _FakeResp:
            return self

        def __exit__(self, *_: object) -> None:
            return None

        def read(self) -> bytes:
            return self._body

    with patch(
        "scripts.pypi_onboard.urllib.request.urlopen",
        return_value=_FakeResp(json.dumps({"info": {"version": "0.1.0"}}).encode("utf-8")),
    ):
        assert check_pypi_status("spendcomb") == (
            "TAKEN",
            "registered on PyPI (latest version: 0.1.0)",
        )
    with patch(
        "scripts.pypi_onboard.urllib.request.urlopen",
        side_effect=urllib.error.HTTPError("https://pypi.org", 404, "Not Found", {}, io.BytesIO()),  # type: ignore[arg-type]
    ):
        assert check_pypi_status("spendcomb") == ("AVAILABLE", "available for registration")
    with patch(
        "scripts.pypi_onboard.urllib.request.urlopen",
        side_effect=urllib.error.HTTPError(
            "https://pypi.org",
            503,
            "Unavailable",
            {},  # type: ignore[arg-type]
            io.BytesIO(),
        ),
    ):
        assert check_pypi_status("spendcomb") == ("UNKNOWN", "HTTP 503: Unavailable")
    with patch(
        "scripts.pypi_onboard.urllib.request.urlopen",
        side_effect=urllib.error.URLError("offline"),
    ):
        status, detail = check_pypi_status("spendcomb")
        assert status == "ERROR"
        assert "offline" in detail


def test_pypi_onboard_dry_run_and_check_pypi() -> None:
    with patch("scripts.pypi_onboard.check_build_tools", return_value=[]):
        assert main(["--dry-run"]) == 0
    with patch("scripts.pypi_onboard.check_build_tools", return_value=["twine"]):
        assert main(["--dry-run"]) == 1
    with (
        patch("scripts.pypi_onboard.check_build_tools", return_value=[]),
        patch(
            "scripts.pypi_onboard.check_pypi_status",
            return_value=("TAKEN", "registered on PyPI (latest version: 0.1.0)"),
        ) as mock_status,
    ):
        assert main(["--dry-run", "--check-pypi"]) == 0
        mock_status.assert_called_once_with(PACKAGE_NAME)
    with pytest.raises(SystemExit) as exc:
        main(["--check-pypi"])
    assert exc.value.code == 2
