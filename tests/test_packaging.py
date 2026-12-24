"""Tests for PEP 639 pyproject.toml metadata and scripts/pypi_onboard.py."""

from __future__ import annotations

import tomllib
from pathlib import Path

from scripts.pypi_onboard import (
    PACKAGE_NAME,
    get_package_version,
    should_release_version,
)

ROOT = Path(__file__).resolve().parent.parent
PYPROJECT_PATH = ROOT / "pyproject.toml"


def test_pyproject_metadata_and_urls() -> None:
    data = tomllib.loads(PYPROJECT_PATH.read_text(encoding="utf-8"))
    project = data["project"]
    assert project["name"] == "spendcomb"
    assert project["license"] == "MIT"
    assert project["dependencies"] == ["pyyaml>=6.0"]
    assert "License :: OSI Approved :: MIT License" not in project["classifiers"]

    opt = project["optional-dependencies"]
    for extra in ("actual", "beancount", "fava", "mcp", "ml", "test", "build", "mutation", "dev"):
        assert extra in opt
    assert opt["actual"] == []

    urls = project["urls"]
    assert urls["Homepage"] == "https://spendcomb.combsmith.com"
    assert urls["Commercial Support"] == "https://combsmith.com"
    assert urls["Repository"] == "https://github.com/combsmith/spendcomb.git"


def test_pypi_onboard_helpers() -> None:
    assert PACKAGE_NAME == "spendcomb"
    version = get_package_version(PYPROJECT_PATH)
    assert version == "0.0.1"
    assert should_release_version("0.0.1", set()) is False
    assert should_release_version("0.1.0", set()) is True
    assert should_release_version("0.1.0", {"v0.1.0"}) is False
