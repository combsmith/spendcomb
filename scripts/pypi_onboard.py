#!/usr/bin/env python3
"""PyPI packaging metadata helper and release-version extractor for SpendComb."""

from __future__ import annotations

import argparse
import importlib.util
import json
import shutil
import subprocess
import sys
import tomllib
import urllib.error
import urllib.request
from collections.abc import Sequence
from pathlib import Path

PACKAGE_NAME = "spendcomb"
PYPI_API_URL = "https://pypi.org/pypi/{name}/json"
PENDING_PUBLISHER_HINT = (
    "Configure PyPI Trusted Publishing (OIDC) at "
    "https://pypi.org/manage/project/spendcomb/settings/publishing/:\n"
    "  Owner:       combsmith\n"
    "  Repository:  spendcomb\n"
    "  Workflow:    publish.yml\n"
    "  Environment: pypi"
)


def get_package_version(pyproject_path: Path) -> str:
    """Read [project].version from pyproject.toml."""
    data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
    version = data.get("project", {}).get("version", "")
    if not isinstance(version, str) or not version.strip():
        raise ValueError(f"Missing [project].version in {pyproject_path}")
    return version.strip()


def should_release_version(version: str, existing_tags: set[str]) -> bool:
    """Return True when v<version> is not yet present in git tags and not placeholder 0.0.1."""
    if version == "0.0.1":
        return False
    return f"v{version}" not in existing_tags


def check_pypi_status(package_name: str = PACKAGE_NAME) -> tuple[str, str]:
    """Query the PyPI JSON API for package registration status."""
    url = PYPI_API_URL.format(name=package_name)
    req = urllib.request.Request(url, headers={"User-Agent": f"pypi-onboard/{package_name}"})  # noqa: S310
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:  # noqa: S310
            data = json.loads(resp.read().decode("utf-8"))
            version = data.get("info", {}).get("version", "unknown")
            return "TAKEN", f"registered on PyPI (latest version: {version})"
    except urllib.error.HTTPError as err:
        if err.code == 404:
            return "AVAILABLE", "available for registration"
        return "UNKNOWN", f"HTTP {err.code}: {err.reason}"
    except (urllib.error.URLError, TimeoutError, ValueError) as exc:
        return "ERROR", str(exc)


def check_build_tools() -> list[str]:
    """Return missing Python build/verification modules."""
    return [mod for mod in ("build", "twine") if importlib.util.find_spec(mod) is None]


def build_package(root_dir: Path) -> tuple[bool, str]:
    """Build sdist and wheel without build isolation."""
    cmd = [sys.executable, "-m", "build", "--no-isolation", str(root_dir)]
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=120, check=False)  # noqa: S603
    if res.returncode != 0:
        return False, res.stderr or res.stdout
    return True, res.stdout


def verify_package(dist_dir: Path) -> tuple[bool, str]:
    """Validate built artifacts using twine check."""
    artifacts = sorted(dist_dir.glob("*.tar.gz")) + sorted(dist_dir.glob("*.whl"))
    if not artifacts:
        return False, "no artifacts found in dist/"
    cmd = [sys.executable, "-m", "twine", "check", *(str(a) for a in artifacts)]
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=60, check=False)  # noqa: S603
    if res.returncode != 0:
        return False, res.stderr or res.stdout
    return True, res.stdout.strip()


def main(argv: Sequence[str] | None = None) -> int:
    """Run onboarding probe, version check, or dry-run build."""
    parser = argparse.ArgumentParser(description="PyPI onboarding & release helper for SpendComb.")
    parser.add_argument("--version", action="store_true", help="Print version and exit.")
    parser.add_argument("--dry-run", action="store_true", help="Check build tools & print setup.")
    parser.add_argument(
        "--check-pypi",
        action="store_true",
        help="Query PyPI JSON API during --dry-run (requires network).",
    )
    parser.add_argument("--build", action="store_true", help="Build and twine-check artifacts.")
    args = parser.parse_args(argv)
    if args.check_pypi and not args.dry_run:
        parser.error("--check-pypi requires --dry-run")

    root_dir = Path(__file__).resolve().parent.parent
    pyproject_path = root_dir / "pyproject.toml"
    if args.version:
        sys.stdout.write(f"{get_package_version(pyproject_path)}\n")
        return 0

    if args.dry_run:
        version = get_package_version(pyproject_path)
        missing = check_build_tools()
        sys.stdout.write(f"Package: {PACKAGE_NAME}\n")
        sys.stdout.write(f"Version: {version}\n")
        if missing:
            sys.stderr.write(f"Missing build tools: {', '.join(missing)}\n")
            return 1
        sys.stdout.write("Build tools: ok (build, twine)\n")
        if args.check_pypi:
            status, detail = check_pypi_status(PACKAGE_NAME)
            sys.stdout.write(f"PyPI status: {status} ({detail})\n")
        sys.stdout.write(f"{PENDING_PUBLISHER_HINT}\n")
        return 0

    if args.build:
        dist_dir = root_dir / "dist"
        if dist_dir.exists():
            shutil.rmtree(dist_dir)
        ok, out = build_package(root_dir)
        if not ok:
            sys.stderr.write(f"Build failed:\n{out}\n")
            return 1
        ok, out = verify_package(dist_dir)
        if not ok:
            sys.stderr.write(f"twine check failed:\n{out}\n")
            return 1
        sys.stdout.write(f"Verified artifacts:\n{out}\n")
        return 0

    sys.stdout.write(f"Package: {PACKAGE_NAME}\n")
    sys.stdout.write(f"Version: {get_package_version(pyproject_path)}\n")
    sys.stdout.write(f"{PENDING_PUBLISHER_HINT}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
