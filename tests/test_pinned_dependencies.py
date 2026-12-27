"""Guard OpenSSF Scorecard Pinned-Dependencies across workflows and lockfiles."""

from __future__ import annotations

import re
import shlex
import tomllib
from pathlib import Path

from packaging.requirements import Requirement

ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS_DIR = ROOT / ".github" / "workflows"
REQ_DIR = ROOT / "requirements"
PYPROJECT = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))

LOCK_EXTRAS: dict[str, list[str]] = {
    "../requirements.txt": [],
    "minimal/requirements.txt": [],
    "ci/requirements.txt": ["test", "beancount", "fava", "mcp"],
    "ci-ml/requirements.txt": ["test", "ml"],
    "browser/requirements.txt": ["test", "browser"],
    "build/requirements.txt": ["build"],
    "mutation/requirements.txt": ["test", "beancount", "fava", "mcp", "mutation"],
    "copilot/requirements.txt": ["dev"],
}

HASH_RE = re.compile(r"--hash=sha256:[0-9a-f]{64}")


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _parse_lock_names(path: Path) -> set[str]:
    names: set[str] = set()
    lines = path.read_text(encoding="utf-8").splitlines()
    current_entry = ""
    for raw in lines:
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        current_entry += stripped.rstrip("\\").strip() + " "
        if stripped.endswith("\\"):
            continue
        assert HASH_RE.search(current_entry), f"Unhashed entry in {path}: {current_entry[:80]}"
        token = current_entry.split()[0]
        assert "==" in token, f"Unpinned entry in {path}: {token}"
        req_name = token.split(";", 1)[0].split("==", 1)[0].split("[", 1)[0]
        names.add(_norm(req_name))
        current_entry = ""
    assert not current_entry, f"Trailing continuation in {path}"
    return names


def test_lockfiles_exist_hashed_and_cover_declared_extras() -> None:
    runtime_deps = PYPROJECT["project"]["dependencies"]
    opt_deps = PYPROJECT["project"]["optional-dependencies"]
    for rel, extras in LOCK_EXTRAS.items():
        lock_path = REQ_DIR / rel
        assert lock_path.is_file(), f"Missing lockfile: {lock_path}"
        locked = _parse_lock_names(lock_path)
        expected_specs = list(runtime_deps) if extras != ["build"] else []
        for extra in extras:
            expected_specs.extend(opt_deps[extra])
        for spec in expected_specs:
            req = Requirement(spec)
            if req.marker and "python_version" in str(req.marker) and "3.14" in str(req.marker):
                continue
            assert _norm(req.name) in locked, f"{rel} missing declared dep {req.name}"


def test_workflows_only_use_hash_pinned_pip_installs() -> None:
    for wf in sorted([*WORKFLOWS_DIR.glob("*.yml"), *WORKFLOWS_DIR.glob("*.yaml")]):
        text = wf.read_text(encoding="utf-8")
        for line in text.splitlines():
            stripped = line.strip()
            if "pip install " not in stripped or stripped.startswith("#"):
                continue
            if "--require-hashes" in stripped:
                continue
            if "--no-deps" in stripped and "--no-build-isolation" in stripped:
                continue
            try:
                tokens = shlex.split(stripped)
            except ValueError:
                tokens = stripped.split()
            if "pip" in tokens and "install" in tokens:
                raise AssertionError(f"Unpinned pip install in {wf.name}: {stripped}")
