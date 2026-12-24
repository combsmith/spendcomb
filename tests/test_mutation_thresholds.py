"""Tests for scripts/check_mutation_thresholds.py."""

from __future__ import annotations

import json
from pathlib import Path

from scripts.check_mutation_thresholds import main


def test_missing_dir_report_only_vs_enforced(tmp_path: Path) -> None:
    missing = tmp_path / "mutants"
    assert main(["--mutants-dir", str(missing), "--report-only"]) == 0
    assert main(["--mutants-dir", str(missing)]) == 1


def test_stats_empty_results(tmp_path: Path) -> None:
    (tmp_path / "mutmut-stats.json").write_text(json.dumps({}), encoding="utf-8")
    assert main(["--mutants-dir", str(tmp_path), "--report-only"]) == 0
    assert main(["--mutants-dir", str(tmp_path)]) == 1


def test_stats_threshold_pass_and_fail(tmp_path: Path) -> None:
    stats = tmp_path / "mutmut-stats.json"
    stats.write_text(
        json.dumps({"killed": 9, "survived": 1, "timeout": 0}),
        encoding="utf-8",
    )
    assert main(["--mutants-dir", str(tmp_path), "--min-kill-rate", "85"]) == 0
    stats.write_text(
        json.dumps({"killed": 5, "survived": 5, "timeout": 0}),
        encoding="utf-8",
    )
    assert main(["--mutants-dir", str(tmp_path), "--min-kill-rate", "80"]) == 1
    assert main(["--mutants-dir", str(tmp_path), "--min-kill-rate", "80", "--report-only"]) == 0


def test_meta_file_fallback(tmp_path: Path) -> None:
    meta = tmp_path / "sample.meta"
    meta.write_text(
        json.dumps({"exit_code_by_key": {"a": 1, "b": 1, "c": 1, "d": 1, "e": 0}}),
        encoding="utf-8",
    )
    assert main(["--mutants-dir", str(tmp_path), "--min-kill-rate", "80"]) == 0


def test_mutmut3_stats_json_falls_back_to_meta(tmp_path: Path) -> None:
    (tmp_path / "mutmut-stats.json").write_text(
        json.dumps({"tests_by_mangled_function_name": {}, "duration_by_test": {}}),
        encoding="utf-8",
    )
    meta = tmp_path / "ring0.meta"
    meta.write_text(
        json.dumps({"exit_code_by_key": {"k1": 1, "k2": 1, "k3": 1, "k4": 0, "k5": None}}),
        encoding="utf-8",
    )
    assert main(["--mutants-dir", str(tmp_path), "--min-kill-rate", "60"]) == 0
    assert main(["--mutants-dir", str(tmp_path), "--min-kill-rate", "75"]) == 1
