"""Verify CI, SonarCloud #1392 isolation, secret-scan, and workflow hygiene."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS_DIR = ROOT / ".github" / "workflows"
CI_PATH = WORKFLOWS_DIR / "ci.yml"
PUBLISH_PATH = WORKFLOWS_DIR / "publish.yml"
SONAR_PATH = WORKFLOWS_DIR / "sonarcloud.yml"
IDEATION_PATH = WORKFLOWS_DIR / "feature-ideation.yml"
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


def _workflow_paths() -> list[Path]:
    return sorted([*WORKFLOWS_DIR.glob("*.yml"), *WORKFLOWS_DIR.glob("*.yaml")])


def test_all_workflow_yaml_files_parse() -> None:
    paths = _workflow_paths()
    assert paths, f"No workflow files found under {WORKFLOWS_DIR}"
    for path in paths:
        try:
            parsed = yaml.safe_load(path.read_text(encoding="utf-8"))
        except yaml.YAMLError as exc:
            pytest.fail(f"{path.name} is not valid YAML: {exc}")
        assert isinstance(parsed, dict), f"{path.name} did not parse to a YAML mapping"
        assert isinstance(parsed.get("jobs"), dict) and parsed["jobs"], (
            f"{path.name} must define non-empty jobs"
        )


def test_publish_workflow_structure_and_hash_locked_build() -> None:
    data = yaml.safe_load(PUBLISH_PATH.read_text(encoding="utf-8"))
    assert data["permissions"] == {}
    jobs = data["jobs"]
    assert {"prepare", "build", "publish", "dry-run", "release"} <= set(jobs)
    assert jobs["publish"]["permissions"] == {"id-token": "write"}
    for job_name, job in jobs.items():
        if job_name != "publish":
            perms = job.get("permissions") or {}
            assert perms.get("id-token") != "write", f"{job_name} must not grant id-token: write"
    build_runs = "\n".join(step.get("run", "") for step in jobs["build"]["steps"])
    assert (
        "--require-hashes --only-binary :all: -r requirements/build/requirements.txt" in build_runs
    )


def test_no_minute_zero_scheduled_workflows() -> None:
    offenders: list[str] = []
    for path in _workflow_paths():
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        trigger = data.get("on", data.get(True, {}))
        if not isinstance(trigger, dict):
            continue
        schedules = trigger.get("schedule") or []
        for entry in schedules:
            if not isinstance(entry, dict):
                continue
            cron = str(entry.get("cron", "")).strip()
            parts = cron.split()
            if parts and parts[0] == "0":
                offenders.append(f"{path.name}: {cron}")
    assert offenders == [], "Minute-0 crons violate org timing policy: " + ", ".join(offenders)


def test_pii_protection_parity_configs() -> None:
    import tomllib

    ci_data = yaml.safe_load(CI_PATH.read_text(encoding="utf-8"))
    assert "PII_CUSTOM_RULES_JSON" not in (ci_data.get("env") or {})
    build_job = ci_data["jobs"]["build-and-test"]
    assert "PII_CUSTOM_RULES_JSON" not in (build_job.get("env") or {})
    checkout_step = build_job["steps"][0]
    assert (checkout_step.get("with") or {}).get("fetch-depth") == 0
    pii_steps = [s for s in build_job["steps"] if s.get("name") == "Zero-PII check"]
    assert len(pii_steps) == 1
    assert (pii_steps[0].get("env") or {}).get("PII_CUSTOM_RULES_JSON") == (
        "${{ secrets.PII_CUSTOM_RULES_JSON }}"
    )
    assert "--redact" in pii_steps[0]["run"]
    assert "--commits" in pii_steps[0]["run"]

    gitleaks_cfg = tomllib.loads(GITLEAKS_PATH.read_text(encoding="utf-8"))
    assert gitleaks_cfg.get("extend", {}).get("useDefault") is True
    assert "allowlist" not in gitleaks_cfg
    allowlists = gitleaks_cfg.get("allowlists") or []
    assert allowlists
    assert "^_bmad/.*\\.(md|markdown)$" in (allowlists[0].get("paths") or [])
    rule_ids = {r.get("id") for r in (gitleaks_cfg.get("rules") or [])}
    assert {"plaid-access-token", "simplefin-access-url"} <= rule_ids

    gitignore_text = (ROOT / ".gitignore").read_text(encoding="utf-8")
    assert "# >>> BEGIN combsmith secrets baseline" in gitignore_text
    assert "# <<< END combsmith secrets baseline <<<" in gitignore_text
    for entry in (
        ".pii-rules.json",
        "notify-state.yaml",
        "spendcomb.yaml",
        "*.ofx",
        "/data/",
        "/output/",
        "/coverage/",
    ):
        assert entry in gitignore_text

    pre_commit_cfg = yaml.safe_load((ROOT / ".pre-commit-config.yaml").read_text(encoding="utf-8"))
    local_hooks = {
        h["id"]: h
        for repo in pre_commit_cfg["repos"]
        if repo["repo"] == "local"
        for h in repo["hooks"]
    }
    assert local_hooks["no-pii"].get("stages") == ["pre-commit"]
    assert local_hooks["no-pii"].get("always_run") is True
    assert "no-pii-pre-push" in local_hooks

    for hook_name in ("pre-commit", "commit-msg", "pre-push"):
        hook_path = ROOT / ".githooks" / hook_name
        assert hook_path.is_file(), f"missing hook: {hook_path}"
        assert hook_path.stat().st_mode & 0o111, f"hook not executable: {hook_path}"
