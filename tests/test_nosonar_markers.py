"""Enforce org inline SonarCloud suppression marker policy across src, tests, and scripts."""

from __future__ import annotations

import io
import re
import tokenize
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCANNED_DIRS = ("src", "tests", "scripts")

KEYWORD = "NO" + "SONAR"
VALID_MARKER = re.compile(r"^#[ \t]*" + KEYWORD + r"\((?P<keys>[^)]*)\)(?P<reason>.*)$")
BARE_RULE_ID = re.compile(r"^[A-Za-z0-9]+$")


def marker_violations(source: str, path: str = "<memory>") -> list[str]:
    violations: list[str] = []
    for tok in tokenize.generate_tokens(io.StringIO(source).readline):
        if tok.type != tokenize.COMMENT or KEYWORD not in tok.string:
            continue
        where = f"{path}:{tok.start[0]}"
        comment = tok.string
        match = VALID_MARKER.match(comment)
        if match is None:
            violations.append(f"{where}: marker must open as {KEYWORD}(S1234) <reason>")
            continue
        if comment.count(KEYWORD) != 1:
            violations.append(f"{where}: only one marker allowed per comment")
            continue
        keys = [k.strip() for k in match.group("keys").split(",")]
        if not keys or any(not BARE_RULE_ID.match(k) for k in keys):
            violations.append(f"{where}: rule keys must be bare IDs")
            continue
        reason = match.group("reason")
        if not reason[:1].isspace() or not re.search(r"\w", reason):
            violations.append(f"{where}: marker needs a reason after the rule")
    return violations


def test_marker_checker_rejects_bad_forms() -> None:
    assert marker_violations(f"x = 1  # {KEYWORD}\n")
    assert marker_violations(f"# {KEYWORD} pythonsecurity:S2083 - safe\nx = 1\n")
    assert marker_violations(f"x = 1  # {KEYWORD}(python:S2083) safe\n")
    assert marker_violations(f"x = 1  # {KEYWORD}(S2083)\n")
    assert marker_violations(f"x = 1  # {KEYWORD}(S2083) validated path\n") == []
    assert marker_violations(f"x = '# {KEYWORD}'\n") == []


def test_all_repo_markers_valid() -> None:
    violations: list[str] = []
    for directory in SCANNED_DIRS:
        for path in sorted((REPO_ROOT / directory).rglob("*.py")):
            rel = path.relative_to(REPO_ROOT).as_posix()
            violations.extend(marker_violations(path.read_text(encoding="utf-8"), rel))
    assert violations == [], "\n".join(violations)
