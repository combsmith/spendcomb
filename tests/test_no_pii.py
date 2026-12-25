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
    is_ignored_path,
    load_custom_rules,
    luhn_valid,
    main,
    scan_text,
)


def _rule_names(
    text: str, rel_path: str = "docs/note.md", rules: Sequence[Rule] | None = None
) -> list[str]:
    return [item.rule for item in scan_text(text, rel_path, rules)]


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(  # noqa: S603
        ["git", "-C", str(repo), *args],  # noqa: S607
        check=True,
        capture_output=True,
        text=True,
        env={
            "GIT_AUTHOR_NAME": "Test User",
            "GIT_AUTHOR_EMAIL": "test@example.com",
            "GIT_COMMITTER_NAME": "Test User",
            "GIT_COMMITTER_EMAIL": "test@example.com",
            "HOME": str(repo),
            "PATH": "/usr/local/bin:/usr/bin:/bin",
        },
    )
    return proc.stdout.strip()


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
    # Non-4-digit groupings: Amex 4-6-5 and Diners 4-6-4
    amex_dash = "3782-" + "822463-" + "10005"
    amex_space = "3782 " + "822463 " + "10005"
    diners_dash = "3056-" + "930902-" + "5904"
    assert "Payment card PAN (Luhn)" in _rule_names(amex_dash, "examples/amex.csv")
    assert "Payment card PAN (Luhn)" in _rule_names(amex_space, "examples/amex.csv")
    assert "Payment card PAN (Luhn)" in _rule_names(diners_dash, "examples/diners.csv")


def test_base_rules_and_whitelists() -> None:
    surname = "Pe" + "try"
    assert _rule_names(f"The {surname} family account") == ["Household surname"]
    assert (
        _rule_names(f"Copyright (c) 2026 Don {surname} — github.com/don-{surname.lower()}/x") == []
    )
    assert _rule_names(f"Reviewed by don{surname.lower()}-bot and {surname.lower()}-projects") == []
    # Real surname or custom name inside @example.com must NOT be suppressed.
    assert _rule_names(f"contact {surname.lower()}-family@example.com") == ["Household surname"]

    gmail = "jane.doe" + "@gmail.com"
    proton = "alice" + "@proton.me"
    assert _rule_names(f"contact {gmail}") == ["Personal email address"]
    assert _rule_names(f"contact {proton}") == ["Personal email address"]
    assert _rule_names("contact your-email" + "@gmail.com or user@example.com") == []
    assert _rule_names("contact support@combsmith.com") == []
    assert _rule_names(f"36422719+don-{surname.lower()}@users.noreply.github.com") == []

    assert _rule_names("ssn=412-" + "55-1234") == ["US Social Security number"]
    assert _rule_names("ssn=123-" + "45-6789 ssn=000-" + "00-0000") == []

    assert _rule_names('HOST = "10.99.' + '88.77"') == ["Private network / Tailscale IP"]
    assert _rule_names('HOST = "192.168.' + '1.5"') == ["Private network / Tailscale IP"]
    assert _rule_names('HOST = "100.64.' + '0.1"') == ["Private network / Tailscale IP"]
    assert _rule_names('DOC = "192.0.2.1"  # CIDR 100.64.' + "0.0/10") == []

    assert _rule_names("path=/home/" + "alice/repos/secret") == ["Private local path"]
    assert _rule_names("path=/home/" + "runner-alice") == ["Private local path"]
    assert _rule_names("path=/Users/" + "alice/Documents/ledger.bean") == ["Private local path"]
    assert _rule_names("path=/users/" + "alice/secret") == ["Private local path"]
    assert _rule_names("path=C:\\Users\\" + "alice\\taxes.pdf") == ["Private local path"]
    assert _rule_names('{"path": "C:\\\\Users\\\\' + 'alice\\\\taxes.pdf"}') == [
        "Private local path"
    ]
    assert _rule_names("repo=SELF-" + "PRIVATE") == ["Private local path"]
    assert _rule_names("path=/home/" + "runner/work/spendcomb") == []
    assert _rule_names("path=C:\\Users\\" + "runneradmin\\work") == []

    plaid_tok = "access-production-" + "a1b2c3d4-e5f6-4789-8012-3456789abcde"
    assert _rule_names(plaid_tok) == ["Plaid / SimpleFIN live credential"]
    simplefin_url = "https://" + "A" * 16 + ":" + "B" * 16 + "@beta-bridge.simplefin" + ".org/s"
    simplefin_encoded = "https://u%401:p%3A2@" + "beta-bridge.simplefin" + ".org"
    assert _rule_names(simplefin_url) == ["Plaid / SimpleFIN live credential"]
    assert _rule_names(simplefin_encoded) == ["Plaid / SimpleFIN live credential"]
    assert _rule_names("https://alice:s3cr3t@bridge.example.com/simplefin") == []


def test_pii_ignore_and_self_skip_narrowed() -> None:
    gmail = "jane.doe" + "@gmail.com"
    assert scan_text(f"contact {gmail}  # pii-" + "ignore", "docs/note.md") == []
    assert scan_text(f"contact {gmail}", "scripts/check_no_pii.py") == []
    assert scan_text(f"contact {gmail}", ".pii-rules.json") == []
    # tests/test_no_pii.py is NO LONGER exempt from scanning.
    assert is_ignored_path("tests/test_no_pii.py") is False
    assert is_ignored_path("src/spendcomb/build/leak.py") is False
    assert is_ignored_path("docs/dist/leak.csv") is False
    assert is_ignored_path("build/output.txt") is True
    assert scan_text(f"contact {gmail}", "tests/test_no_pii.py") != []


def test_decode_bytes_utf16_latin1_utf32_and_nul_fail_closed() -> None:
    le_bytes = b"\xff\xfe" + "Alexandra".encode("utf-16-le")
    be_bytes = b"\xfe\xff" + "Alexandra".encode("utf-16-be")
    assert "Alexandra" in decode_bytes(le_bytes, "a.txt")
    assert "Alexandra" in decode_bytes(be_bytes, "b.txt")
    assert "café" in decode_bytes(b"caf\xe9,12.00", "export.csv")
    with pytest.raises(ValueError, match="binary/NUL"):
        decode_bytes(b"abc\x00def", "blob.bin")
    # UTF-32LE and UTF-32BE BOMs must fail closed.
    with pytest.raises(ValueError, match="UTF-32"):
        decode_bytes(b"\xff\xfe\x00\x00" + b"A\x00\x00\x00", "u32le.txt")
    with pytest.raises(ValueError, match="UTF-32"):
        decode_bytes(b"\x00\x00\xfe\xff" + b"\x00\x00\x00A", "u32be.txt")
    # UTF-16 payload containing an embedded NUL code unit must fail closed.
    with pytest.raises(ValueError, match="binary/NUL"):
        decode_bytes(b"\xff\xfe" + "A\x00B".encode("utf-16-le"), "nul16.txt")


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
    assert _rule_names("Alexandra@example.com", "docs/note.md", combined) == ["Kid name"]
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
    gmail = "jane.doe" + "@gmail.com"
    msg_file = tmp_path / "COMMIT_EDITMSG"
    msg_file.write_text(f"fix: clean\n# comment {gmail} ignored\n", encoding="utf-8")
    assert main(["--root", str(tmp_path), "--commit-msg-file", str(msg_file)]) == 0

    msg_file.write_text(f"fix: contact {gmail}\n", encoding="utf-8")
    rc = main(["--root", str(tmp_path), "--commit-msg-file", str(msg_file), "--redact"])
    err = capsys.readouterr().err
    assert rc == 1
    assert "[REDACTED len=" in err
    assert gmail not in err


@pytest.mark.skipif(shutil.which("git") is None, reason="git binary not installed")
def test_cli_staged_commits_blobs_stdin_and_tag_with_git(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.delenv("PII_CUSTOM_RULES_JSON", raising=False)
    monkeypatch.delenv("SPENDCOMB_PII_RULES_FILE", raising=False)
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    gmail = "jane.doe" + "@gmail.com"
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")

    clean = repo / "clean.txt"
    clean.write_text("synthetic entry user@example.com\n", encoding="utf-8")
    _git(repo, "add", "clean.txt")
    assert main(["--root", str(repo), "--staged"]) == 0
    _git(repo, "commit", "-m", "chore: initial clean commit")

    bad_file = repo / "bad.txt"
    bad_file.write_text(f"leak={gmail}\n", encoding="utf-8")
    _git(repo, "add", "bad.txt")
    rc = main(["--root", str(repo), "--staged", "--redact"])
    err = capsys.readouterr().err
    assert rc == 1
    assert "[REDACTED len=" in err
    assert gmail not in err

    # Commit the leaked blob and then delete it in a second commit; --commits MUST still catch it.
    _git(repo, "commit", "-m", "chore: intermediate leak")
    bad_sha = _git(repo, "rev-parse", "HEAD")
    _git(repo, "rm", "bad.txt")
    _git(repo, "commit", "-m", "chore: remove intermediate leak")
    assert main(["--root", str(repo)]) == 0
    assert main(["--root", str(repo), "--tree", "HEAD"]) == 0
    assert main(["--root", str(repo), "--commits", "HEAD~2..HEAD", "--redact"]) == 1

    # --stdin-commits catches intermediate leaked SHA supplied via stdin.
    import io

    monkeypatch.setattr("sys.stdin", io.StringIO(bad_sha + "\n"))
    assert main(["--root", str(repo), "--stdin-commits", "--redact"]) == 1

    # --tag catches PII inside annotated tag message, nested tag chain, and tag-to-blob.
    _git(repo, "tag", "-a", "v0.1.0-leak", "-m", f"tag leak {gmail}")
    tag_sha = _git(repo, "rev-parse", "v0.1.0-leak")
    assert main(["--root", str(repo), "--tag", tag_sha, "--redact"]) == 1

    # Nested annotated tag (outer clean -> inner leaked)
    _git(repo, "tag", "-a", "v0.1.0-outer", tag_sha, "-m", "clean outer tag")
    outer_sha = _git(repo, "rev-parse", "v0.1.0-outer")
    assert main(["--root", str(repo), "--tag", outer_sha, "--redact"]) == 1

    # Typechange (symlink -> regular file with leak -> deleted) caught by --commits.
    sym = repo / "tc_target"
    sym.symlink_to("clean.txt")
    _git(repo, "add", "tc_target")
    _git(repo, "commit", "-m", "chore: add symlink")
    sym.unlink()
    sym.write_text(f"leak={gmail}\n", encoding="utf-8")
    _git(repo, "add", "tc_target")
    _git(repo, "commit", "-m", "chore: typechange to regular file")
    _git(repo, "rm", "tc_target")
    _git(repo, "commit", "-m", "chore: remove typechanged file")
    assert main(["--root", str(repo), "--commits", "HEAD~2..HEAD", "--redact"]) == 1

    # Author/committer header PII caught by --commits.
    subprocess.run(  # noqa: S603
        ["git", "-C", str(repo), "commit", "--allow-empty", "-m", "clean msg"],  # noqa: S607
        check=True,
        capture_output=True,
        env={
            "GIT_AUTHOR_NAME": "Test User",
            "GIT_AUTHOR_EMAIL": gmail,
            "GIT_COMMITTER_NAME": "Test User",
            "GIT_COMMITTER_EMAIL": "test@example.com",
            "HOME": str(repo),
            "PATH": "/usr/local/bin:/usr/bin:/bin",
        },
    )
    assert main(["--root", str(repo), "--commits", "HEAD~1..HEAD", "--redact"]) == 1

    # Mutually exclusive CLI mode flags must fail cleanly.
    with pytest.raises(SystemExit) as exc_info:
        main(["--root", str(repo), "--staged", "--tree", "HEAD"])
    assert exc_info.value.code == 2


@pytest.mark.skipif(shutil.which("git") is None, reason="git binary not installed")
def test_pre_push_hook_delete_only_empty_rev_list_and_nested_tag(tmp_path: Path) -> None:
    hook = Path(__file__).resolve().parent.parent / ".githooks" / "pre-push"
    repo = tmp_path / "hook_repo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    (repo / "scripts").mkdir()
    repo_root = Path(__file__).resolve().parent.parent
    scanner = repo_root / "scripts" / "check_no_pii.py"
    shutil.copy2(scanner, repo / "scripts" / "check_no_pii.py")
    shutil.copy2(repo_root / ".gitleaks.toml", repo / ".gitleaks.toml")
    (repo / "clean.txt").write_text("ok user@example.com\n", encoding="utf-8")
    _git(repo, "add", "clean.txt", "scripts/check_no_pii.py", ".gitleaks.toml")
    _git(repo, "commit", "-m", "chore: seed repo")
    head_sha = _git(repo, "rev-parse", "HEAD")

    # Delete-only push exits 0 cleanly without running scans.
    zeros = "0" * 40
    res_del = subprocess.run(  # noqa: S603
        ["sh", str(hook), "origin"],  # noqa: S607
        cwd=repo,
        input=f"(delete) {zeros} refs/heads/old {head_sha}\n",
        text=True,
        capture_output=True,
        check=False,
    )
    assert res_del.returncode == 0

    # Nested annotated tag carrying a leak is blocked by pre-push.
    gmail = "jane.doe" + "@gmail.com"
    _git(repo, "tag", "-a", "inner", "-m", f"inner {gmail}")
    inner_sha = _git(repo, "rev-parse", "inner")
    _git(repo, "tag", "-a", "outer", inner_sha, "-m", "clean outer")
    outer_sha = _git(repo, "rev-parse", "outer")
    res_tag = subprocess.run(  # noqa: S603
        ["sh", str(hook), "origin"],  # noqa: S607
        cwd=repo,
        input=f"refs/tags/outer {outer_sha} refs/tags/outer {zeros}\n",
        text=True,
        capture_output=True,
        check=False,
    )
    assert res_tag.returncode != 0

    # Bad remote_sha triggers rev-list cleanly when falling back on a configured remote.
    remote = tmp_path / "bare.git"
    subprocess.run(["git", "init", "--bare", str(remote)], check=True, capture_output=True)  # noqa: S603, S607
    _git(repo, "remote", "add", "origin", str(remote))
    res_ok = subprocess.run(  # noqa: S603
        ["sh", str(hook), "origin"],  # noqa: S607
        cwd=repo,
        input=f"refs/heads/main {head_sha} refs/heads/main {zeros}\n",
        text=True,
        capture_output=True,
        check=False,
    )
    assert res_ok.returncode == 0


def test_repository_contains_no_pii() -> None:
    assert main([]) == 0


@pytest.mark.parametrize(
    "text",
    [
        "http://192.168." + "1.5/admin",
        "host is 10.0." + "0.1.",
        "/home/" + "alice",
        "C:\\Users\\" + "alice",
    ],
)
def test_private_ip_and_home_path_boundaries(text: str) -> None:
    assert scan_text(text, "x.txt")
