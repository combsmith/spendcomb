"""Tests for _safe_io (PinnedDir, bounded readers, SSRF/BasicAuth) and sanitizers."""

from __future__ import annotations

import io
import os
import socket
import urllib.error
import urllib.request
from collections.abc import Sequence
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from spendcomb._safe_io import (
    PinnedDir,
    _PinnedHTTPConnection,
    _PinnedHTTPHandler,
    _PinnedHTTPSConnection,
    _PinnedHTTPSHandler,
    _SafeRedirectHandler,
    build_safe_opener,
    extract_basic_auth_from_url,
    load_bounded_yaml,
    max_archive_bytes,
    max_document_bytes,
    max_line_bytes,
    read_bounded_bytes,
    read_bounded_lines,
    redact_url,
    resolve_pinned_address,
    validate_endpoint_url,
)
from spendcomb.exceptions import InputLimitError, UnsafeEndpointError
from spendcomb.models import Finding, SubscriptionRule, Transaction, VerdictRecord
from spendcomb.protocols import Detector, LedgerAdapter, Notifier, discover_plugins
from spendcomb.sanitizers import (
    clean_text,
    markdown_safe_text,
    quote_beancount_string,
    terminal_safe_text,
    validate_beancount_account,
    validate_beancount_tag_or_link,
    validate_currency,
    validate_iso_date,
)


def test_bounded_readers_and_yaml(tmp_path: Path) -> None:
    sample = tmp_path / "data.yaml"
    sample.write_text("key: value\n", encoding="utf-8")
    assert read_bounded_bytes(sample, limit=64) == b"key: value\n"
    assert load_bounded_yaml(sample, limit=64) == {"key": "value"}
    assert load_bounded_yaml("a: 1\n", limit=64) == {"a": 1}
    assert load_bounded_yaml(b"b: 2\n", limit=64) == {"b": 2}
    with pytest.raises(InputLimitError):
        read_bounded_bytes(sample, limit=4)
    with pytest.raises(InputLimitError):
        load_bounded_yaml("x" * 100, limit=16)
    with pytest.raises(InputLimitError):
        load_bounded_yaml(b"y" * 100, limit=16)

    lines = list(read_bounded_lines(io.BytesIO(b"one\ntwo\n"), limit=16))
    assert lines == [b"one\n", b"two\n"]
    with pytest.raises(InputLimitError):
        list(read_bounded_lines(io.BytesIO(b"x" * 20), limit=8))


def test_pinned_dir_atomic_write_and_symlink_refusal(tmp_path: Path) -> None:
    target_dir = tmp_path / "state"
    with PinnedDir(target_dir, create=True) as pdir:
        out = pdir.write_atomic("state.yaml", lambda h: h.write("version: 1\n"), mode=0o600)
        assert out.exists()
        assert (os.stat(out).st_mode & 0o777) == 0o600
        assert pdir.open_bytes("state.yaml", limit=64) == b"version: 1\n"
        with pytest.raises(InputLimitError):
            pdir.open_bytes("state.yaml", limit=4)
        with pytest.raises(ValueError):
            pdir.open_bytes("../escape.yaml")

    link = target_dir / "link.yaml"
    link.symlink_to(tmp_path / "outside.yaml")
    with PinnedDir(target_dir) as pdir, pytest.raises(OSError):
        pdir.open_bytes("link.yaml")

    link_dir = tmp_path / "symdir"
    link_dir.symlink_to(target_dir)
    with pytest.raises(ValueError):
        PinnedDir(link_dir)


def test_basic_auth_extraction_and_redaction() -> None:
    raw = "https://alice:s3cr3t@beta-bridge.simplefin.org/simplefin/accounts"
    clean, header = extract_basic_auth_from_url(raw)
    assert clean == "https://beta-bridge.simplefin.org/simplefin/accounts"
    assert header is not None and header.startswith("Basic ")
    assert "s3cr3t" not in redact_url(raw)
    assert redact_url("https://example.com/a") == "https://example.com/a"
    plain_url, plain_header = extract_basic_auth_from_url("https://example.com/api")
    assert plain_url == "https://example.com/api"
    assert plain_header is None


def test_ssrf_and_redirect_guards() -> None:
    assert validate_endpoint_url("https://1.1.1.1/api") == "https://1.1.1.1/api"
    with pytest.raises(UnsafeEndpointError):
        validate_endpoint_url("file:///etc/passwd")
    with pytest.raises(UnsafeEndpointError):
        validate_endpoint_url("http://example.com/hook")
    with pytest.raises(UnsafeEndpointError):
        validate_endpoint_url("https://user:pass@example.com/hook")
    with pytest.raises(UnsafeEndpointError):
        validate_endpoint_url("https://127.0.0.1/admin")
    with pytest.raises(UnsafeEndpointError):
        validate_endpoint_url("https://169.254.169.254/latest/meta-data/")
    with pytest.raises(UnsafeEndpointError):
        validate_endpoint_url("https://[::ffff:127.0.0.1]/admin")
    assert (
        validate_endpoint_url("http://127.0.0.1:8123/api", allow_local_targets=True)
        == "http://127.0.0.1:8123/api"
    )
    with patch("socket.getaddrinfo", return_value=[(2, 1, 6, "", ("10.0.0.5", 443))]):
        with pytest.raises(UnsafeEndpointError):
            validate_endpoint_url("https://rebind.example/api")

    opener = build_safe_opener()
    assert opener is not None
    handler = _SafeRedirectHandler(allow_local_targets=False)
    post_req = urllib.request.Request("https://example.com/hook", method="POST")
    with pytest.raises(UnsafeEndpointError):
        handler.redirect_request(post_req, None, 302, "Found", {}, "https://other.example/x")
    get_req = urllib.request.Request(
        "https://example.com/feed",
        headers={"Authorization": "Bearer secret"},
        method="GET",
    )
    with patch("socket.getaddrinfo", return_value=[(2, 1, 6, "", ("93.184.216.34", 443))]):
        redir = handler.redirect_request(
            get_req, None, 302, "Found", {}, "https://other.example/feed"
        )
    assert not redir.has_header("Authorization")


def test_sanitizers_and_beancount_validators() -> None:
    assert clean_text("Acme\ufffd  Corp ") == "Acme Corp"
    assert clean_text(None) == ""
    assert terminal_safe_text("Shop\x1b]52;c;ZGF0YQ==\x07\nRow\x00") == "Shop Row"
    assert markdown_safe_text("A | <script>") == "A \\| &lt;script&gt;"
    assert validate_iso_date("2026-12-23") == "2026-12-23"
    with pytest.raises(ValueError):
        validate_iso_date("2026-12-23\n2026-12-24")
    assert validate_currency("usd") == "USD"
    with pytest.raises(ValueError):
        validate_currency("USD\nopen")
    assert validate_beancount_account("Expenses:Subscriptions:Cloud") == (
        "Expenses:Subscriptions:Cloud"
    )
    with pytest.raises(ValueError):
        validate_beancount_account("Expenses:Bad\n2026-01-01 open Assets:Injected")
    assert validate_beancount_tag_or_link("sub-streamflix") == "sub-streamflix"
    with pytest.raises(ValueError):
        validate_beancount_tag_or_link("bad tag")
    assert quote_beancount_string('Say "hi"\nnow') == '"Say \\"hi\\" now"'


class _FakeAdapter:
    name = "fake"

    def load_transactions(self) -> list[Transaction]:
        return []

    def apply_verdict(self, verdict: VerdictRecord, *, write: bool = False) -> bool:
        return write


class _FakeDetector:
    name = "fake-det"

    def detect(
        self,
        transactions: Sequence[Transaction],
        subscriptions: Sequence[SubscriptionRule],
    ) -> list[Finding]:
        return []


class _FakeNotifier:
    name = "fake-notify"

    def notify(self, findings: Sequence[Finding]) -> int:
        return len(findings)


def test_protocols_and_discover_plugins(monkeypatch: pytest.MonkeyPatch) -> None:
    assert isinstance(_FakeAdapter(), LedgerAdapter)
    assert isinstance(_FakeDetector(), Detector)
    assert isinstance(_FakeNotifier(), Notifier)
    ep = SimpleNamespace(name="demo", load=lambda: _FakeDetector)
    monkeypatch.setattr("spendcomb.protocols.metadata.entry_points", lambda group: [ep])
    found = discover_plugins("spendcomb.detectors")
    assert found == {"demo": _FakeDetector}


def test_safe_io_env_limits_and_extra_branches(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SPENDCOMB_MAX_LINE_BYTES", "2048")
    monkeypatch.setenv("SPENDCOMB_MAX_DOCUMENT_BYTES", "4096")
    monkeypatch.setenv("SPENDCOMB_MAX_ARCHIVE_BYTES", "8192")
    assert max_line_bytes() == 2048
    assert max_document_bytes() == 4096
    assert max_archive_bytes() == 8192
    monkeypatch.setenv("SPENDCOMB_MAX_LINE_BYTES", "0")
    with pytest.raises(ValueError):
        max_line_bytes()
    monkeypatch.setenv("SPENDCOMB_MAX_LINE_BYTES", "nope")
    with pytest.raises(ValueError):
        max_line_bytes()

    monkeypatch.delenv("SPENDCOMB_MAX_LINE_BYTES", raising=False)
    # Cover empty URL / IPv6 redaction / credential extraction / missing hostname / DNS error.
    ipv6_url = "https://u%401:p%3A2@[::1]:8443/path"
    assert "***:***" in redact_url(ipv6_url)
    clean_v6, auth_v6 = extract_basic_auth_from_url(ipv6_url)
    assert clean_v6 == "https://[::1]:8443/path"
    assert auth_v6 is not None and auth_v6.startswith("Basic ")
    with pytest.raises(UnsafeEndpointError):
        validate_endpoint_url("https:///nohost")
    with pytest.raises(UnsafeEndpointError):
        validate_endpoint_url("https://[::1]/loop")
    import socket

    with patch("socket.getaddrinfo", side_effect=socket.gaierror("fail")):
        with pytest.raises(UnsafeEndpointError):
            validate_endpoint_url("https://nx.invalid/api")

    # Ensure atomic write cleans up temp file if body writer raises.
    with PinnedDir(tmp_path / "cleanup", create=True) as pdir:

        def _boom(handle: object) -> None:
            raise RuntimeError("boom")

        with pytest.raises(RuntimeError, match="boom"):
            pdir.write_atomic("broken.yaml", _boom)
        assert list((tmp_path / "cleanup").iterdir()) == []


def test_resolve_pinned_address_and_pinned_handlers() -> None:
    assert resolve_pinned_address("https://1.1.1.1/hook") == "1.1.1.1"
    assert (
        resolve_pinned_address("http://127.0.0.1:8123/api", allow_local_targets=True) == "127.0.0.1"
    )
    with patch("socket.getaddrinfo", return_value=[(2, 1, 6, "", ("93.184.216.34", 443))]):
        assert resolve_pinned_address("https://example.com/hook") == "93.184.216.34"
    with patch("socket.getaddrinfo", return_value=[(2, 1, 6, "", ("93.184.216.34", 80))]):
        with pytest.raises(UnsafeEndpointError, match="Plaintext HTTP"):
            resolve_pinned_address("http://example.com/hook", allow_local_targets=True)
    with patch("socket.getaddrinfo", return_value=[(2, 1, 6, "", ("10.0.0.5", 443))]):
        with pytest.raises(UnsafeEndpointError):
            resolve_pinned_address("https://rebind.example/hook", allow_local_targets=False)
    with patch("socket.getaddrinfo", return_value=[]):
        with pytest.raises(UnsafeEndpointError):
            resolve_pinned_address("https://empty.example/hook")
    with patch("socket.getaddrinfo", side_effect=socket.gaierror("nxdomain")):
        with pytest.raises(UnsafeEndpointError):
            resolve_pinned_address("https://missing.example/hook")

    opener = build_safe_opener(allow_local_targets=True, pinned_address="127.0.0.1")
    assert any(isinstance(h, _PinnedHTTPHandler) for h in opener.handlers)
    assert any(isinstance(h, _PinnedHTTPSHandler) for h in opener.handlers)

    raw_sock = MagicMock()
    http_conn = _PinnedHTTPConnection("example.com", port=8080, timeout=5)
    http_conn.pinned_address = "127.0.0.1"
    with patch("socket.create_connection", return_value=raw_sock) as mock_conn:
        http_conn.connect()
        mock_conn.assert_called_once_with(("127.0.0.1", 8080), 5, None)
        assert http_conn.sock is raw_sock

    wrapped_sock = MagicMock()
    mock_ctx = MagicMock()
    mock_ctx.wrap_socket.return_value = wrapped_sock
    https_conn = _PinnedHTTPSConnection("example.com", port=443, timeout=5, context=mock_ctx)
    https_conn.pinned_address = "93.184.216.34"
    with patch("socket.create_connection", return_value=raw_sock) as mock_conn:
        https_conn.connect()
        mock_conn.assert_called_once_with(("93.184.216.34", 443), 5, None)
        mock_ctx.wrap_socket.assert_called_once_with(raw_sock, server_hostname="example.com")
        assert https_conn.sock is wrapped_sock

    http_handler = _PinnedHTTPHandler("127.0.0.1")
    with patch.object(http_handler, "do_open") as mock_open:
        http_handler.http_open(urllib.request.Request("http://example.local/api"))
        conn_cls = mock_open.call_args.args[0]
        assert conn_cls.pinned_address == "127.0.0.1"

    https_handler = _PinnedHTTPSHandler("93.184.216.34")
    with patch.object(https_handler, "do_open") as mock_open:
        https_handler.https_open(urllib.request.Request("https://example.com/hook"))
        conn_cls = mock_open.call_args.args[0]
        assert conn_cls.pinned_address == "93.184.216.34"


def _isolate_proxy_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Drop proxy settings and bypass proxies for ``pinned.invalid``."""
    for var in ("http_proxy", "https_proxy", "all_proxy"):
        monkeypatch.delenv(var, raising=False)
        monkeypatch.delenv(var.upper(), raising=False)
    monkeypatch.setenv("no_proxy", "pinned.invalid")
    monkeypatch.setenv("NO_PROXY", "pinned.invalid")


def test_pinned_http_opener_connects_to_pinned_address_and_keeps_host(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The pinned HTTP handler must dial the pinned IP, not re-resolve the hostname."""
    import http.server
    import socket
    import threading
    from typing import Any

    _isolate_proxy_env(monkeypatch)
    seen_hosts: list[str] = []

    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            seen_hosts.append(self.headers.get("Host", ""))
            body = b"pinned-ok"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: object) -> None:
            return

    server = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        opener = build_safe_opener(allow_local_targets=True, pinned_address="127.0.0.1")
        # ``pinned.invalid`` never resolves (RFC 6761); reaching the server proves pinning.
        real_getaddrinfo = socket.getaddrinfo

        def _no_hostname_lookup(host: str, *args: Any, **kwargs: Any) -> Any:
            assert host != "pinned.invalid", "pinned hostname must not be resolved"
            return real_getaddrinfo(host, *args, **kwargs)

        with patch("socket.getaddrinfo", _no_hostname_lookup):
            with opener.open(f"http://pinned.invalid:{port}/probe", timeout=5) as resp:
                assert resp.read() == b"pinned-ok"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
    assert seen_hosts == [f"pinned.invalid:{port}"]


def test_pinned_https_opener_dials_pinned_address(monkeypatch: pytest.MonkeyPatch) -> None:
    """The pinned HTTPS handler must dial the pinned IP on the URL's port."""
    _isolate_proxy_env(monkeypatch)
    calls: list[tuple[object, ...]] = []

    def _fake_create_connection(*args: object, **kwargs: object) -> socket.socket:
        calls.append(args)
        raise OSError("stop before TLS")

    opener = build_safe_opener(pinned_address="93.184.216.34")
    with patch("spendcomb._safe_io.socket.create_connection", _fake_create_connection):
        with pytest.raises(urllib.error.URLError):
            opener.open("https://pinned.invalid:8443/x", timeout=5)
    assert calls and calls[0][0] == ("93.184.216.34", 8443)
