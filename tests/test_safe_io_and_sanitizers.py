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
    raw = "https://alice:s3cr3t@bridge.example.com/simplefin/accounts"
    clean, header = extract_basic_auth_from_url(raw)
    assert clean == "https://bridge.example.com/simplefin/accounts"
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
    with patch("socket.getaddrinfo", return_value=[(2, 1, 6, "", ("192.0.2.1", 443))]):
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
    with patch("socket.getaddrinfo", return_value=[(2, 1, 6, "", ("192.0.2.1", 443))]):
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
    import ssl

    real_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    https_conn = _PinnedHTTPSConnection("example.com", port=443, timeout=5, context=real_ctx)
    https_conn.pinned_address = "93.184.216.34"
    with (
        patch("socket.create_connection", return_value=raw_sock) as mock_conn,
        patch.object(real_ctx, "wrap_socket", return_value=wrapped_sock) as mock_wrap,
    ):
        https_conn.connect()
        mock_conn.assert_called_once_with(("93.184.216.34", 443), 5, None)
        assert real_ctx.minimum_version == ssl.TLSVersion.TLSv1_2
        mock_wrap.assert_called_once_with(raw_sock, server_hostname="example.com")
        assert https_conn.sock is wrapped_sock

    http_handler = _PinnedHTTPHandler("127.0.0.1")
    with patch.object(http_handler, "do_open") as mock_open:
        http_handler.http_open(urllib.request.Request("http://example.local/api"))
        conn_cls = mock_open.call_args.args[0]
        assert conn_cls.pinned_address == "127.0.0.1"
    # Second cross-origin request on standalone handler re-resolves instead of reusing 127.0.0.1.
    with (
        patch(
            "spendcomb._safe_io.resolve_pinned_address",
            return_value="93.184.216.34",
        ) as mock_repin,
        patch.object(http_handler, "do_open") as mock_open,
    ):
        http_handler.http_open(urllib.request.Request("https://other.example/api"))
        assert mock_open.call_args.args[0].pinned_address == "93.184.216.34"
        mock_repin.assert_called_once()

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


def test_local_only_plaintext_http_and_ipv4_mapped_guards() -> None:
    with pytest.raises(UnsafeEndpointError, match="Plaintext HTTP"):
        validate_endpoint_url("http://93.184.216.34/hook", allow_local_targets=True)
    with patch("socket.getaddrinfo", return_value=[(2, 1, 6, "", ("93.184.216.34", 80))]):
        with pytest.raises(UnsafeEndpointError, match="Plaintext HTTP"):
            validate_endpoint_url("http://example.com/hook", allow_local_targets=True)
    assert (
        validate_endpoint_url("http://127.0.0.1:8123/api", allow_local_targets=True)
        == "http://127.0.0.1:8123/api"
    )
    assert (
        validate_endpoint_url("https://93.184.216.34/api", allow_local_targets=True)
        == "https://93.184.216.34/api"
    )
    with pytest.raises(UnsafeEndpointError, match="Plaintext HTTP"):
        resolve_pinned_address("http://[::ffff:93.184.216.34]/hook", allow_local_targets=True)
    assert (
        resolve_pinned_address("http://[::ffff:127.0.0.1]:8123/api", allow_local_targets=True)
        == "::ffff:127.0.0.1"
    )
    # Cloud IMDS, unspecified, multicast, and TEST-NETs must be blocked for plaintext HTTP.
    for blocked in (
        "http://169.254.169.254/latest/meta-data/",
        "http://0.0.0.0/api",
        "http://224.0.0.1/api",
        "http://192.0.2.1/api",
        "http://[::ffff:169.254.169.254]/api",
    ):
        with pytest.raises(UnsafeEndpointError, match="Plaintext HTTP"):
            validate_endpoint_url(blocked, allow_local_targets=True)
    # Reject port :0, invalid ports, IPv6 zone IDs, and non-HTTP(S) schemes on safe openers.
    for bad_url in (
        "https://example.com:0/api",
        "https://example.com:abc/api",
        "https://example.com:99999/api",
        "http://[fe80::1%25eth0]:8123/api",
    ):
        with pytest.raises(UnsafeEndpointError):
            validate_endpoint_url(bad_url, allow_local_targets=True, resolve_dns=False)
    safe_opener = build_safe_opener(allow_local_targets=True)
    for bad_scheme in ("data:text/plain,hello", "file:///etc/passwd", "ftp://example.com/a"):
        with pytest.raises(UnsafeEndpointError, match="Unsupported URL scheme"):
            safe_opener.open(bad_scheme)
    # _PinState must re-resolve on A -> B -> A return hop (consume initial address once).
    from spendcomb._safe_io import _PinState

    state = _PinState("1.1.1.1", allow_local_targets=False)
    assert state.resolve_for(urllib.request.Request("https://a.example/1")) == "1.1.1.1"
    with patch("socket.getaddrinfo", return_value=[(2, 1, 6, "", ("93.184.216.34", 443))]):
        assert state.resolve_for(urllib.request.Request("https://b.example/2")) == "93.184.216.34"
    with patch("socket.getaddrinfo", return_value=[(2, 1, 6, "", ("8.8.8.8", 443))]):
        assert state.resolve_for(urllib.request.Request("https://a.example/3")) == "8.8.8.8"
    # redact_url must not crash on malformed ports.
    assert "***:***" in redact_url("https://u:p@example.com:notaport/x")


def test_redirect_downgrade_relative_and_origin_header_stripping() -> None:
    handler = _SafeRedirectHandler(allow_local_targets=True)
    https_req = urllib.request.Request(
        "https://example.com/a",
        headers={"Authorization": "Bearer secret", "Cookie": "sid=1"},
        method="GET",
    )
    https_req.add_unredirected_header("Proxy-Authorization", "Basic abc")
    # Block https -> http downgrade even when allow_local_targets=True.
    with pytest.raises(UnsafeEndpointError, match="downgrade"):
        handler.redirect_request(https_req, None, 302, "Found", {}, "http://127.0.0.1:8123/b")

    # Relative Location resolves via urljoin and keeps Authorization on same effective origin.
    with patch("socket.getaddrinfo", return_value=[(2, 1, 6, "", ("93.184.216.34", 443))]):
        same_origin = handler.redirect_request(
            urllib.request.Request(
                "https://example.com:443/a",
                headers={"Authorization": "Bearer keep"},
                method="GET",
            ),
            None,
            302,
            "Found",
            {},
            "/next/page",
        )
    assert same_origin.full_url == "https://example.com:443/next/page"
    assert same_origin.get_header("Authorization") == "Bearer keep"

    # Port-only origin change strips Authorization, Proxy-Authorization, and Cookie.
    with patch("socket.getaddrinfo", return_value=[(2, 1, 6, "", ("93.184.216.34", 8443))]):
        cross_port = handler.redirect_request(
            https_req,
            None,
            302,
            "Found",
            {},
            "https://example.com:8443/b",
        )
    assert not cross_port.has_header("Authorization")
    assert not cross_port.has_header("Proxy-authorization")
    assert not cross_port.has_header("Cookie")


def test_pinned_opener_disables_ambient_proxy_and_repins_per_hop(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import http.server
    import threading
    from typing import Any

    monkeypatch.setenv("HTTP_PROXY", "http://198.51.100.99:3128")
    monkeypatch.setenv("HTTPS_PROXY", "http://198.51.100.99:3128")
    monkeypatch.setenv("ALL_PROXY", "http://198.51.100.99:3128")
    monkeypatch.delenv("NO_PROXY", raising=False)
    monkeypatch.delenv("no_proxy", raising=False)

    seen_auth_b: list[str | None] = []
    server_b_port: list[int] = []

    class _ServerB(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            seen_auth_b.append(self.headers.get("Authorization"))
            body = b"hop-b-ok"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: object) -> None:
            return

    class _ServerA(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(302)
            self.send_header("Location", f"http://second.local:{server_b_port[0]}/final")
            self.end_headers()

        def log_message(self, format: str, *args: object) -> None:
            return

    srv_b = http.server.HTTPServer(("127.0.0.1", 0), _ServerB)
    server_b_port.append(srv_b.server_address[1])
    srv_a = http.server.HTTPServer(("127.0.0.1", 0), _ServerA)
    port_a = srv_a.server_address[1]
    t_a = threading.Thread(target=srv_a.serve_forever, daemon=True)
    t_b = threading.Thread(target=srv_b.serve_forever, daemon=True)
    t_a.start()
    t_b.start()
    try:
        opener = build_safe_opener(allow_local_targets=True, pinned_address="127.0.0.1")
        # ProxyHandler({}) suppresses the default env-reading ProxyHandler without
        # registering any *_open method in opener.handlers.
        assert not any(
            isinstance(h, urllib.request.ProxyHandler) and h.proxies for h in opener.handlers
        )
        real_getaddrinfo = socket.getaddrinfo
        looked_up: list[str] = []

        def _fake_dns(host: str, port: object, *args: Any, **kwargs: Any) -> Any:
            looked_up.append(host)
            assert host != "first.invalid", "initial pinned hop must not resolve DNS"
            if host == "second.local":
                return [(2, 1, 6, "", ("127.0.0.1", int(port or 80)))]
            return real_getaddrinfo(host, port, *args, **kwargs)

        req = urllib.request.Request(
            f"http://first.invalid:{port_a}/start",
            headers={"Authorization": "Bearer tok"},
            method="GET",
        )
        with patch("socket.getaddrinfo", _fake_dns):
            with opener.open(req, timeout=5) as resp:
                assert resp.read() == b"hop-b-ok"
    finally:
        srv_a.shutdown()
        srv_a.server_close()
        srv_b.shutdown()
        srv_b.server_close()
        t_a.join(timeout=5)
        t_b.join(timeout=5)
    assert "second.local" in looked_up
    assert seen_auth_b == [None]


def test_pinned_https_tls_floor_no_downgrade_and_fd_cleanup() -> None:
    import ssl

    raw_sock = MagicMock()
    wrapped_sock = MagicMock()

    ctx_default = ssl.create_default_context()
    ctx_default.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
    conn_floor = _PinnedHTTPSConnection("pinned.invalid", port=443, timeout=5, context=ctx_default)
    conn_floor.pinned_address = "93.184.216.34"
    with (
        patch("spendcomb._safe_io.socket.create_connection", return_value=raw_sock),
        patch("socket.getaddrinfo", side_effect=AssertionError("must not resolve DNS")),
        patch.object(ctx_default, "wrap_socket", return_value=wrapped_sock) as mock_wrap,
    ):
        conn_floor.connect()
    assert ctx_default.minimum_version == ssl.TLSVersion.TLSv1_2
    mock_wrap.assert_called_once_with(raw_sock, server_hostname="pinned.invalid")

    ctx_v13 = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx_v13.minimum_version = ssl.TLSVersion.TLSv1_3
    conn_v13 = _PinnedHTTPSConnection("pinned.invalid", port=443, timeout=5, context=ctx_v13)
    conn_v13.pinned_address = "93.184.216.34"
    with (
        patch("spendcomb._safe_io.socket.create_connection", return_value=raw_sock),
        patch.object(ctx_v13, "wrap_socket", return_value=wrapped_sock),
    ):
        conn_v13.connect()
    assert ctx_v13.minimum_version == ssl.TLSVersion.TLSv1_3

    fail_sock = MagicMock()
    ctx_fail = ssl.create_default_context()
    conn_fail = _PinnedHTTPSConnection("pinned.invalid", port=443, timeout=5, context=ctx_fail)
    conn_fail.pinned_address = "93.184.216.34"
    with (
        patch("spendcomb._safe_io.socket.create_connection", return_value=fail_sock),
        patch.object(ctx_fail, "wrap_socket", side_effect=ssl.SSLError("boom")),
        pytest.raises(ssl.SSLError, match="boom"),
    ):
        conn_fail.connect()
    fail_sock.close.assert_called_once()
