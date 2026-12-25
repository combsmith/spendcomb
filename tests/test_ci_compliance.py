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
    trigger = data.get("on", data.get(True, {}))
    assert "merge_group" in trigger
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


_EXCLUDED_MD_DIRS = frozenset(
    {
        ".git",
        "_bmad-output",
        ".venv",
        "venv",
        "mutants",
        "build",
        "dist",
        ".worktrees",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        "node_modules",
    }
)
_FENCE_RE = re.compile(r"^\s{0,3}(`{3,}|~{3,})(.*)$")
_HEADING_RE = re.compile(r"^(#{1,6})\s+(.+?)\s*$")


def _find_duplicate_headings_in_text(text: str, label: str) -> list[str]:
    duplicates: list[str] = []
    seen: set[str] = set()
    fence_char: str | None = None
    fence_len = 0
    for lineno, line in enumerate(text.splitlines(), start=1):
        fence_match = _FENCE_RE.match(line)
        if fence_char is None:
            if fence_match:
                marker, rest = fence_match.group(1), fence_match.group(2)
                if marker[0] != "`" or "`" not in rest:
                    fence_char = marker[0]
                    fence_len = len(marker)
                    continue
        else:
            if (
                fence_match
                and fence_match.group(1)[0] == fence_char
                and len(fence_match.group(1)) >= fence_len
                and fence_match.group(2).strip() == ""
            ):
                fence_char = None
                fence_len = 0
            continue
        match = _HEADING_RE.match(line)
        if not match:
            continue
        heading = match.group(2).strip().lower()
        if heading in seen:
            duplicates.append(f"{label}:{lineno}: {heading}")
        seen.add(heading)
    return duplicates


def test_no_duplicate_markdown_headings() -> None:
    duplicates: list[str] = []
    for path in sorted(ROOT.rglob("*.md")):
        rel = path.relative_to(ROOT)
        if any(part in _EXCLUDED_MD_DIRS for part in rel.parts):
            continue
        duplicates.extend(
            _find_duplicate_headings_in_text(path.read_text(encoding="utf-8"), str(rel))
        )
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
    expected_jobs = {"prepare", "build", "publish", "dry-run", "release"}
    assert expected_jobs <= set(jobs)
    for job_name, job in jobs.items():
        assert job.get("timeout-minutes") == 10, f"{job_name} missing timeout-minutes"
    assert jobs["publish"]["permissions"] == {"id-token": "write"}
    for job_name, job in jobs.items():
        if job_name != "publish":
            perms = job.get("permissions") or {}
            assert perms.get("id-token") != "write", f"{job_name} must not grant id-token: write"
    build_runs = "\n".join(step.get("run", "") for step in jobs["build"]["steps"])
    assert (
        "--require-hashes --only-binary :all: -r requirements/build/requirements.txt" in build_runs
    )
    prepare_runs = "\n".join(step.get("run", "") for step in jobs["prepare"]["steps"])
    assert "$(git tag)" not in prepare_runs
    assert "git tag |" in prepare_runs
    assert 'GITHUB_REF}" != "refs/heads/main"' in prepare_runs
    assert 'if [ "${VERSION}" = "0.0.1" ]; then' in prepare_runs
    assert "should_publish=false" in prepare_runs.split('echo "should_publish=true"', 1)[0]


def test_minute_zero_cron_detector_variants() -> None:
    for bad in (
        "0 * * * *",
        "00 6 * * *",
        "* * * * *",
        "*/15 * * * *",
        "0,30 * * * *",
        "0-5 * * * *",
        "0/20 * * * *",
        "17 6 * *",
        "² * * * *",
        "5-0 * * * *",
        "59-5 * * * *",
        "60 * * * *",
    ):
        assert _cron_fires_at_minute_zero(bad), f"expected minute-0 match for {bad!r}"
    for good in ("17 6 * * 0", "5-55/10 * * * *", "15,45 * * * *"):
        assert not _cron_fires_at_minute_zero(good), f"unexpected match for {good!r}"


def test_duplicate_heading_detector_handles_nested_fences() -> None:
    sample = "# Top\n````markdown\n```markdown\n# Example\n```\n# Example\n````\n## Real\n## Real\n"
    dups = _find_duplicate_headings_in_text(sample, "doc.md")
    assert dups == ["doc.md:9: real"]


def _is_ascii_uint(value: str) -> bool:
    return bool(value) and value.isascii() and value.isdigit()


def _cron_fires_at_minute_zero(cron: str) -> bool:
    parts = cron.split()
    if len(parts) != 5:
        return True
    minute_field = parts[0]
    for item in minute_field.split(","):
        if not item:
            return True
        if "/" in item:
            pieces = item.split("/")
            if len(pieces) != 2 or not _is_ascii_uint(pieces[1]) or int(pieces[1]) <= 0:
                return True
            base = pieces[0]
        else:
            base = item
        if base == "*":
            return True
        if "-" in base:
            bounds = base.split("-")
            if len(bounds) != 2 or not _is_ascii_uint(bounds[0]) or not _is_ascii_uint(bounds[1]):
                return True
            lo, hi = int(bounds[0]), int(bounds[1])
            if not (0 <= lo <= hi <= 59) or lo == 0:
                return True
        elif not _is_ascii_uint(base):
            return True
        else:
            val = int(base)
            if val == 0 or val > 59:
                return True
    return False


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
            if _cron_fires_at_minute_zero(cron):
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
