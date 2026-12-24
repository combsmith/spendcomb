"""Verify CI, SonarCloud #1392 isolation, secret-scan, and workflow hygiene."""

from __future__ import annotations

import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
CI_PATH = ROOT / ".github" / "workflows" / "ci.yml"
SONAR_PATH = ROOT / ".github" / "workflows" / "sonarcloud.yml"
IDEATION_PATH = ROOT / ".github" / "workflows" / "feature-ideation.yml"
GITLEAKS_PATH = ROOT / ".gitleaks.toml"


def test_ci_preserves_required_jobs_and_gitleaks() -> None:
    data = yaml.safe_load(CI_PATH.read_text(encoding="utf-8"))
    assert data["name"] == "CI"
    assert data["permissions"] == {}
    jobs = data["jobs"]
    assert jobs["build-and-test"]["name"] == "build-and-test"
    assert jobs["secret-scan"]["name"] == "Secret scan (gitleaks)"
    assert jobs["coverage"]["name"] == "coverage"
    assert "minimal-deps-gate" in jobs
    assert GITLEAKS_PATH.is_file()

    text = CI_PATH.read_text(encoding="utf-8")
    assert (
        "gitleaks detect --source . --config .gitleaks.toml --redact --verbose --exit-code 1"
        in text
    )
    assert "GITLEAKS_CHECKSUM" in text
    assert "--proto '=https'" in text
    assert "--proto-redir '=https'" in text
    assert "sha256sum -c" in text


def test_sonarcloud_isolates_token_from_pr_code() -> None:
    data = yaml.safe_load(SONAR_PATH.read_text(encoding="utf-8"))
    assert data["permissions"] == {}
    assert "merge_group" in data[True] if True in data else "merge_group" in data["on"]
    jobs = data["jobs"]
    assert "coverage" in jobs
    assert "sonarcloud" in jobs
    assert jobs["sonarcloud"]["name"] == "SonarCloud"
    assert "SONAR_TOKEN" not in str(jobs["coverage"])
    assert jobs["sonarcloud"]["needs"] == "coverage"


def test_feature_ideation_has_real_project_context() -> None:
    text = IDEATION_PATH.read_text(encoding="utf-8")
    assert "TODO: Replace this" not in text
    assert "SpendComb" in text


def test_no_duplicate_markdown_headings() -> None:
    heading_re = re.compile(r"^(#{1,6})\s+(.+?)\s*$")
    duplicates: list[str] = []
    for path in sorted(ROOT.rglob("*.md")):
        if ".git" in path.parts or "_bmad-output" in path.parts:
            continue
        seen: set[str] = set()
        in_fence = False
        for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            if line.strip().startswith("```"):
                in_fence = not in_fence
                continue
            if in_fence:
                continue
            match = heading_re.match(line)
            if not match:
                continue
            heading = match.group(2).strip().lower()
            if heading in seen:
                duplicates.append(f"{path.relative_to(ROOT)}:{lineno}: {heading}")
            seen.add(heading)
    assert duplicates == [], "\n".join(duplicates)


def test_all_workflow_yaml_files_parse() -> None:
    workflows_dir = ROOT / ".github" / "workflows"
    for path in sorted(workflows_dir.glob("*.yml")):
        parsed = yaml.safe_load(path.read_text(encoding="utf-8"))
        assert isinstance(parsed, dict), f"{path.name} did not parse to a YAML mapping"
