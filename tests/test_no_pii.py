"""Tests for the fail-closed PII scanner and repository cleanliness."""

from __future__ import annotations

import json
import shutil
import subprocess
from collections.abc import Sequence
from pathlib import Path

import pytest

from scripts.check_no_pii import (
    BASE_RULES,
    Rule,
    decode_bytes,
    load_custom_rules,
    luhn_valid,
    main,
    scan_text,
)


def _rule_names(
    text: str, rel_path: str = "docs/note.md", rules: Sequence[Rule] | None = None
) -> list[str]:
    return [item.rule for item in scan_text(text, rel_path, rules)]


def _git(repo: Path, *args: str) -> None:
    subprocess.run(  # noqa: S603
        ["git", "-C", str(repo), *args],  # noqa: S607
        check=True,
        capture_output=True,
        env={
            "GIT_AUTHOR_NAME": "Test User",
            "GIT_AUTHOR_EMAIL": "test@example.com",
            "GIT_COMMITTER_NAME": "Test User",
            "GIT_COMMITTER_EMAIL": "test@example.com",
            "HOME": str(repo),
            "PATH": "/usr/local/bin:/usr/bin:/bin",
        },
    )


def test_luhn_and_hash_exclusion() -> None:
    sample = "4" + "1" * 14 + "1"
    assert luhn_valid("4111" + "1111" + "1111" + "1111") is True
    assert luhn_valid("4111" + "1111" + "1111" + "1112") is False
    assert "Payment card PAN (Luhn)" in _rule_names(sample, "examples/bad.csv")
    hash_line = "pyyaml==6.0.2 --hash=sha256:" + "4" * 16 + "a" * 48
    assert scan_text(hash_line, "requirements/ci/requirements.txt") == []
    assert "Payment card PAN (Luhn)" in _rule_names(
        "bad: " + "4111" + "1111" + "1111" + "1111", "examples/x.csv"
    )


def test_base_rules_and_whitelists() -> None:
    assert _rule_names("The Petry family account") == ["Household surname"]
    assert _rule_names("Copyright (c) 2026 Don Petry — github.com/don-petry/spendcomb") == []
    assert _rule_names("Reviewed by donpetry-bot and petry-projects") == []

    assert _rule_names("contact jane.doe@gmail.com") == ["Personal email address"]
    assert _rule_names("contact alice@proton.me") == ["Personal email address"]
    assert _rule_names("contact your-email@gmail.com or user@example.com") == []
    assert _rule_names("contact support@combsmith.com") == []
    assert _rule_names("36422719+don-petry@users.noreply.github.com") == []

    assert _rule_names("ssn=412-55-1234") == ["US Social Security number"]
    assert _rule_names("ssn=123-45-6789 ssn=000-00-0000") == []

    assert _rule_names('HOST = "10.99.88.77"') == ["Private network / Tailscale IP"]
    assert _rule_names('HOST = "192.168.1.5"') == ["Private network / Tailscale IP"]
    assert _rule_names('HOST = "100.64.0.1"') == ["Private network / Tailscale IP"]
    assert _rule_names('DOC = "192.0.2.1"  # CIDR 100.64.0.0/10') == []

    assert _rule_names("path=/home/alice/repos/secret") == ["Private local path"]
    assert _rule_names("path=/Users/alice/Documents/ledger.bean") == ["Private local path"]
    assert _rule_names(r"path=C:\Users\alice\taxes.pdf") == ["Private local path"]
    assert _rule_names("repo=self-private") == ["Private local path"]
    assert _rule_names("path=/home/runner/work/spendcomb") == []

    plaid_tok = "access-production-" + "a1b2c3d4-e5f6-4789-8012-3456789abcde"
    assert _rule_names(plaid_tok) == ["Plaid / SimpleFIN live credential"]
    simplefin_url = "https://" + "A" * 16 + ":" + "B" * 16 + "@beta-bridge.simplefin.org/simplefin"
    assert _rule_names(simplefin_url) == ["Plaid / SimpleFIN live credential"]
    assert _rule_names("https://alice:s3cr3t@bridge.example.com/simplefin") == []


def test_pii_ignore_and_self_skip() -> None:
    assert scan_text("contact jane.doe@gmail.com  # pii-ignore", "docs/note.md") == []
    assert scan_text("contact jane.doe@gmail.com", "scripts/check_no_pii.py") == []
    assert scan_text("contact jane.doe@gmail.com", ".pii-rules.json") == []


def test_decode_bytes_utf16_latin1_and_nul_fail_closed() -> None:
    le_bytes = b"\xff\xfe" + "Alexandra".encode("utf-16-le")
    be_bytes = b"\xfe\xff" + "Alexandra".encode("utf-16-be")
    assert "Alexandra" in decode_bytes(le_bytes, "a.txt")
    assert "Alexandra" in decode_bytes(be_bytes, "b.txt")
    assert "café" in decode_bytes(b"caf\xe9,12.00", "export.csv")
    with pytest.raises(ValueError, match="binary/NUL"):
        decode_bytes(b"abc\x00def", "blob.bin")


def test_custom_rules_env_file_and_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    payload = [
        {
            "name": "Kid name",
            "pattern": r"\bAlexandra\b",
            "flags": "i",
            "whitelist": [r"Alexandra Avenue"],
            "skip_files": ["docs/public.md"],
        }
    ]
    custom = load_custom_rules({"PII_CUSTOM_RULES_JSON": json.dumps(payload)}, tmp_path)
    combined = [*BASE_RULES, *custom]
    assert _rule_names("Alexandra has practice", "docs/note.md", combined) == ["Kid name"]
    assert _rule_names("123 Alexandra Avenue", "docs/note.md", combined) == []
    assert _rule_names("Alexandra has practice", "docs/public.md", combined) == []

    rules_file = tmp_path / ".pii-rules.json"
    rules_file.write_text(json.dumps(payload), encoding="utf-8")
    assert len(load_custom_rules({}, tmp_path)) == 1

    with pytest.raises(ValueError, match="Invalid JSON"):
        load_custom_rules({"PII_CUSTOM_RULES_JSON": "{bad json"}, tmp_path)
    with pytest.raises(ValueError, match="JSON array"):
        load_custom_rules(
            {"PII_CUSTOM_RULES_JSON": json.dumps({"name": "x", "pattern": "y"})}, tmp_path
        )
    with pytest.raises(ValueError, match="Invalid regex"):
        load_custom_rules(
            {"PII_CUSTOM_RULES_JSON": json.dumps([{"name": "x", "pattern": "[bad"}])}, tmp_path
        )

    monkeypatch.setenv("PII_CUSTOM_RULES_JSON", "{bad")
    assert main(["--root", str(tmp_path)]) == 2


def test_cli_commit_msg_file_and_redact(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.delenv("PII_CUSTOM_RULES_JSON", raising=False)
    monkeypatch.delenv("SPENDCOMB_PII_RULES_FILE", raising=False)
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    msg_file = tmp_path / "COMMIT_EDITMSG"
    msg_file.write_text("fix: clean\n# comment jane.doe@gmail.com ignored\n", encoding="utf-8")
    assert main(["--root", str(tmp_path), "--commit-msg-file", str(msg_file)]) == 0

    msg_file.write_text("fix: contact jane.doe@gmail.com\n", encoding="utf-8")
    rc = main(["--root", str(tmp_path), "--commit-msg-file", str(msg_file), "--redact"])
    err = capsys.readouterr().err
    assert rc == 1
    assert "[REDACTED len=" in err
    assert "jane.doe@gmail.com" not in err


@pytest.mark.skipif(shutil.which("git") is None, reason="git binary not installed")
def test_cli_staged_and_commits_with_git(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.delenv("PII_CUSTOM_RULES_JSON", raising=False)
    monkeypatch.delenv("SPENDCOMB_PII_RULES_FILE", raising=False)
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")

    clean = repo / "clean.txt"
    clean.write_text("synthetic entry user@example.com\n", encoding="utf-8")
    _git(repo, "add", "clean.txt")
    assert main(["--root", str(repo), "--staged"]) == 0
    _git(repo, "commit", "-m", "chore: initial clean commit")

    bad_file = repo / "bad.txt"
    bad_file.write_text("leak=jane.doe@gmail.com\n", encoding="utf-8")
    _git(repo, "add", "bad.txt")
    rc = main(["--root", str(repo), "--staged", "--redact"])
    err = capsys.readouterr().err
    assert rc == 1
    assert "[REDACTED len=" in err
    assert "jane.doe@gmail.com" not in err

    _git(repo, "reset", "HEAD", "bad.txt")
    bad_file.unlink()

    clean.write_text("updated\n", encoding="utf-8")
    _git(repo, "add", "clean.txt")
    _git(repo, "commit", "-m", "chore: leak jane.doe@gmail.com\n\nBody text")
    assert main(["--root", str(repo), "--commits", "HEAD~1..HEAD", "--redact"]) == 1


def test_repository_contains_no_pii() -> None:
    assert main([]) == 0


@pytest.mark.parametrize(
    "text",
    ["http://192.168.1.5/admin", "host is 10.0.0.1.", "/home/alice", "C:\\Users\\alice"],
)
def test_private_ip_and_home_path_boundaries(text: str) -> None:
    assert scan_text(text, "x.txt")
