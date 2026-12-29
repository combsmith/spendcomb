"""Safe file I/O, bounded readers, and SSRF-resistant HTTP helpers for SpendComb."""

from __future__ import annotations

import base64
import errno
import http.client
import io
import ipaddress
import os
import socket
import ssl
import stat
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import IO, Any

import yaml

from spendcomb.exceptions import ConfigurationError, InputLimitError, UnsafeEndpointError

MAX_LINE_BYTES_ENV = "SPENDCOMB_MAX_LINE_BYTES"
MAX_DOCUMENT_BYTES_ENV = "SPENDCOMB_MAX_DOCUMENT_BYTES"
MAX_ARCHIVE_BYTES_ENV = "SPENDCOMB_MAX_ARCHIVE_BYTES"

DEFAULT_MAX_LINE_BYTES = 1 << 20  # 1 MiB
DEFAULT_MAX_DOCUMENT_BYTES = 128 << 20  # 128 MiB
DEFAULT_MAX_ARCHIVE_BYTES = 256 << 20  # 256 MiB

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_DIR_SEARCH = getattr(os, "O_PATH", 0) or getattr(os, "O_SEARCH", 0) or os.O_RDONLY

DIR_FD_SUPPORTED = (
    bool(_O_NOFOLLOW and _O_DIRECTORY)
    and all(fn in os.supports_dir_fd for fn in (os.open, os.mkdir, os.rename, os.unlink, os.stat))
    and os.listdir in os.supports_fd
)

_SYMLINK_ERRNOS = frozenset({errno.ELOOP, errno.EMLINK, errno.ENOTDIR})


def _env_limit(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ValueError(f"{name} must be a positive integer, got {raw!r}") from exc
    if value <= 0:
        raise ValueError(f"{name} must be a positive integer, got {raw!r}")
    return value


def max_line_bytes() -> int:
    """Return configured maximum byte length for a single line."""
    return _env_limit(MAX_LINE_BYTES_ENV, DEFAULT_MAX_LINE_BYTES)


def max_document_bytes() -> int:
    """Return configured maximum byte length for a document."""
    return _env_limit(MAX_DOCUMENT_BYTES_ENV, DEFAULT_MAX_DOCUMENT_BYTES)


def max_archive_bytes() -> int:
    """Return configured maximum uncompressed byte length for an archive."""
    return _env_limit(MAX_ARCHIVE_BYTES_ENV, DEFAULT_MAX_ARCHIVE_BYTES)


def is_darwin_system_symlink(cur: Path) -> bool:
    """Return True only for macOS top-level aliases pointing into the private volume root."""
    if sys.platform != "darwin" or len(cur.parts) != 2 or not os.path.islink(cur):
        return False
    target = Path(os.path.realpath(cur))
    return target.parts[1:2] == ("private",) and target.parts[2:] == cur.parts[1:]


def reject_symlink_ancestors(raw: str | Path) -> Path:
    """Reject traversal, NUL bytes, and non-system symlink components before resolve()."""
    text = str(raw)
    if not text or "\x00" in text:
        raise ConfigurationError(f"Invalid path: {raw!r}")
    candidate = Path(text)
    if ".." in candidate.parts:
        raise ConfigurationError(f"Path traversal ('..') is forbidden: {raw!r}")
    cwd_abs = Path(os.path.abspath(os.getcwd()))
    abs_candidate = Path(os.path.abspath(text))
    if not candidate.is_absolute():
        cur = cwd_abs
        for part in candidate.parts:
            cur = cur / part
            if os.path.islink(cur):
                raise ConfigurationError(f"Refusing symlink path: {raw!r}")
        if not abs_candidate.is_relative_to(cwd_abs):
            raise ConfigurationError(f"Relative path escapes working directory: {raw!r}")
        return abs_candidate
    parts = abs_candidate.parts
    cur = Path(parts[0])
    for part in parts[1:]:
        cur = cur / part
        if is_darwin_system_symlink(cur):
            cur = Path(os.path.realpath(cur))
            continue
        if os.path.islink(cur):
            raise ConfigurationError(f"Refusing symlink path: {raw!r}")
    return cur


def read_bounded_bytes(path: Path, limit: int | None = None) -> bytes:
    """Read a regular file up to limit bytes via PinnedDir parent-FD confinement."""
    raw = str(path)
    if not raw or "\x00" in raw or ".." in path.parts:
        raise InputLimitError(f"Unsafe file path: {path!r}")
    abs_path = Path(os.path.abspath(raw))
    if os.path.islink(abs_path):
        raise InputLimitError(f"Refusing symlink file: {path}")
    if not abs_path.name:
        raise InputLimitError(f"Refusing directory root: {path}")
    with PinnedDir(abs_path.parent) as pdir:
        return pdir.open_bytes(abs_path.name, limit=limit)


def read_bounded_text(path: Path, limit: int | None = None) -> str:
    """Read a regular UTF-8 file up to limit bytes, replacing invalid bytes safely."""
    return read_bounded_bytes(path, limit=limit).decode("utf-8", errors="replace")


def read_bounded_response(resp: Any, limit: int | None = None) -> bytes:
    """Read an HTTP response stream in 64 KiB chunks enforcing max_document_bytes."""
    cap = max_document_bytes() if limit is None else limit
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = resp.read(min(65536, cap - total + 1))
        if not chunk:
            break
        total += len(chunk)
        if total > cap:
            raise InputLimitError(f"HTTP response exceeds {cap} bytes ({MAX_DOCUMENT_BYTES_ENV})")
        chunks.append(chunk)
    return b"".join(chunks)


def read_bounded_lines(
    stream: io.BufferedIOBase | IO[bytes],
    limit: int | None = None,
) -> Iterator[bytes]:
    """Yield lines from a binary stream, raising InputLimitError if any line exceeds limit."""
    cap = max_line_bytes() if limit is None else limit
    while True:
        line = stream.readline(cap + 1)
        if not line:
            break
        if len(line) > cap:
            raise InputLimitError(f"Input line exceeds {cap} bytes ({MAX_LINE_BYTES_ENV})")
        yield line


def load_bounded_yaml(source: Path | str | bytes, limit: int | None = None) -> Any:
    """Parse YAML via safe_load after enforcing a strict byte-size cap."""
    cap = max_document_bytes() if limit is None else limit
    if isinstance(source, Path):
        raw = read_bounded_bytes(source, limit=cap)
        text = raw.decode("utf-8")
    elif isinstance(source, bytes):
        if len(source) > cap:
            raise InputLimitError(f"YAML payload exceeds {cap} bytes ({MAX_DOCUMENT_BYTES_ENV})")
        text = source.decode("utf-8")
    else:
        if len(source.encode("utf-8")) > cap:
            raise InputLimitError(f"YAML payload exceeds {cap} bytes ({MAX_DOCUMENT_BYTES_ENV})")
        text = source
    return yaml.safe_load(text)


def _check_name(name: str) -> None:
    if not name or name in (".", "..") or "/" in name or os.sep in name or "\x00" in name:
        raise ValueError(f"Invalid path component: {name!r}")


def _open_dir_at(parent_fd: int, name: str, create: bool, display: Path) -> int:
    flags = _O_DIR_SEARCH | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC
    try:
        return os.open(name, flags, dir_fd=parent_fd)
    except FileNotFoundError:
        if not create:
            raise
    except OSError as exc:
        if exc.errno in _SYMLINK_ERRNOS:
            raise ValueError(f"Refusing symlink or non-directory component: {display}") from exc
        raise
    os.mkdir(name, 0o700, dir_fd=parent_fd)
    try:
        return os.open(name, flags, dir_fd=parent_fd)
    except OSError as exc:
        if exc.errno in _SYMLINK_ERRNOS:
            raise ValueError(f"Refusing symlink or non-directory component: {display}") from exc
        raise


def _open_pinned_fd(path: Path, create: bool) -> int:
    abs_path = Path(os.path.abspath(str(path)))
    parts = abs_path.parts
    if not parts:
        raise ValueError(f"Empty path: {path}")
    fd = os.open(parts[0], _O_DIR_SEARCH | _O_DIRECTORY | _O_CLOEXEC)
    cur = Path(parts[0])
    try:
        for part in parts[1:]:
            cur = cur / part
            nxt = _open_dir_at(fd, part, create, cur)
            os.close(fd)
            fd = nxt
        return fd
    except BaseException:
        os.close(fd)
        raise


class PinnedDir:
    """Directory handle anchored via dir_fd/O_NOFOLLOW to prevent path-swap TOCTOU races."""

    def __init__(self, path: Path, *, create: bool = False) -> None:
        self.path = Path(os.path.abspath(str(path)))
        if DIR_FD_SUPPORTED:
            self.fd: int | None = _open_pinned_fd(self.path, create)
            self._identity: tuple[int, int] | None = None
        else:
            self.fd = None
            if create:
                self.path.mkdir(parents=True, exist_ok=True)
            st = os.lstat(self.path)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
                raise ValueError(f"Refusing symlink or non-directory: {self.path}")
            self._identity = (st.st_dev, st.st_ino)

    def __enter__(self) -> PinnedDir:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def close(self) -> None:
        """Close the underlying directory descriptor."""
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None

    def _target(self, name: str) -> str:
        if self.fd is not None:
            return name
        st = os.lstat(self.path)
        if stat.S_ISLNK(st.st_mode) or (st.st_dev, st.st_ino) != self._identity:
            raise ValueError(f"Directory identity changed: {self.path}")
        return str(self.path / name)

    def _dir_kw(self) -> dict[str, int]:
        return {"dir_fd": self.fd} if self.fd is not None else {}

    def open_bytes(self, name: str, *, limit: int | None = None) -> bytes:
        """Read name inside this pinned directory up to limit bytes."""
        _check_name(name)
        cap = max_document_bytes() if limit is None else limit
        flags = os.O_RDONLY | _O_NOFOLLOW | _O_CLOEXEC | _O_NONBLOCK
        fd = os.open(self._target(name), flags, **self._dir_kw())
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise InputLimitError(f"Refusing non-regular file: {self.path / name}")
            if _O_NONBLOCK:
                os.set_blocking(fd, True)
            if st.st_size > cap:
                raise InputLimitError(f"{self.path / name} exceeds {cap} bytes")
            chunks: list[bytes] = []
            total = 0
            while True:
                chunk = os.read(fd, min(65536, cap - total + 1))
                if not chunk:
                    break
                total += len(chunk)
                if total > cap:
                    raise InputLimitError(f"{self.path / name} exceeds {cap} bytes")
                chunks.append(chunk)
            return b"".join(chunks)
        finally:
            os.close(fd)

    def _discard(self, name: str) -> None:
        try:
            os.unlink(self._target(name), **self._dir_kw())
        except (OSError, ValueError):
            return

    def unlink_if_exists(self, name: str) -> None:
        """Unlink name inside this pinned directory, ignoring only FileNotFoundError."""
        _check_name(name)
        try:
            os.unlink(self._target(name), **self._dir_kw())
        except FileNotFoundError:
            return

    def _write_temp(
        self,
        name: str,
        write_body: Callable[[IO[str]], Any],
        *,
        mode: int = 0o600,
    ) -> str:
        _check_name(name)
        tmp_name = f".{name}.{os.getpid()}.{uuid.uuid4().hex}.tmp"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_CLOEXEC
        fd = os.open(self._target(tmp_name), flags, mode, **self._dir_kw())
        try:
            if hasattr(os, "fchmod"):
                os.fchmod(fd, mode)
            with os.fdopen(fd, "w", encoding="utf-8", closefd=False) as handle:
                write_body(handle)
                handle.flush()
                os.fsync(fd)
        except BaseException:
            os.close(fd)
            self._discard(tmp_name)
            raise
        os.close(fd)
        return tmp_name

    def _replace_temp(self, tmp_name: str, name: str) -> Path:
        try:
            if self.fd is not None:
                os.replace(tmp_name, name, src_dir_fd=self.fd, dst_dir_fd=self.fd)
            else:
                os.replace(self._target(tmp_name), self._target(name))
        except BaseException:
            self._discard(tmp_name)
            raise
        return self.path / name

    def write_atomic(
        self,
        name: str,
        write_body: Callable[[IO[str]], Any],
        *,
        mode: int = 0o600,
    ) -> Path:
        """Atomically write name via sibling temp file + fsync + os.replace."""
        tmp_name = self._write_temp(name, write_body, mode=mode)
        return self._replace_temp(tmp_name, name)


def _safe_port_value(parsed: urllib.parse.SplitResult) -> int | None:
    try:
        return parsed.port
    except ValueError:
        return None


def redact_url(raw_url: str) -> str:
    """Return URL with any embedded userinfo replaced for safe logging/errors."""
    parsed = urllib.parse.urlsplit(raw_url)
    if parsed.username is None and parsed.password is None:
        return raw_url
    host = parsed.hostname or ""
    if ":" in host:
        host = f"[{host}]"
    port = _safe_port_value(parsed)
    netloc = f"***:***@{host}:{port}" if port is not None else f"***:***@{host}"
    return urllib.parse.urlunsplit((parsed.scheme, netloc, parsed.path, parsed.query, ""))


def _parse_port(parsed: urllib.parse.SplitResult, scheme: str) -> int:
    try:
        port = parsed.port
    except ValueError as exc:
        raise UnsafeEndpointError(f"Invalid port in URL: {redact_url(parsed.geturl())}") from exc
    if port is not None:
        if port <= 0 or port > 65535:
            raise UnsafeEndpointError(f"Invalid port in URL: {redact_url(parsed.geturl())}")
        return port
    return 443 if scheme == "https" else 80


def extract_basic_auth_from_url(raw_url: str) -> tuple[str, str | None]:
    """Strip user:pass from a URL (e.g. SimpleFIN Access URL) into an Authorization header."""
    parsed = urllib.parse.urlsplit(raw_url)
    if parsed.username is None and parsed.password is None:
        return raw_url, None
    user = urllib.parse.unquote(parsed.username or "")
    password = urllib.parse.unquote(parsed.password or "")
    token = base64.b64encode(f"{user}:{password}".encode()).decode("ascii")
    host = parsed.hostname or ""
    if ":" in host:
        host = f"[{host}]"
    port = _safe_port_value(parsed)
    netloc = f"{host}:{port}" if port is not None else host
    clean = urllib.parse.urlunsplit((parsed.scheme, netloc, parsed.path, parsed.query, ""))
    return clean, f"Basic {token}"


_NON_LOCAL_HTTP_NETS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("2001:db8::/32"),
)
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")  # NOSONAR(S1313) RFC 6598 block, not a host


def _is_local_http_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Allowlist loopback, RFC1918, CGNAT, and IPv6 ULA for local plaintext HTTP."""
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return _is_local_http_ip(ip_obj.ipv4_mapped)
    if ip_obj.is_link_local or ip_obj.is_multicast or ip_obj.is_unspecified or ip_obj.is_reserved:
        return False
    if any(ip_obj in net for net in _NON_LOCAL_HTTP_NETS):
        return False
    return bool(ip_obj.is_loopback or ip_obj.is_private or ip_obj in _CGNAT_NET)


def _is_disallowed_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return _is_disallowed_ip(ip_obj.ipv4_mapped)
    return bool(
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_unspecified
        or ip_obj.is_reserved
        or not ip_obj.is_global
    )


def _effective_origin(parsed: urllib.parse.SplitResult) -> tuple[str, str, int]:
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    port = _parse_port(parsed, scheme)
    return (scheme, host, port)


def _getaddrinfo_or_raise(hostname: str, port: int) -> list[str]:
    try:
        infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise UnsafeEndpointError(f"Cannot resolve host: {hostname}") from exc
    if not infos:
        raise UnsafeEndpointError(f"Cannot resolve host: {hostname}")
    return [str(info[4][0]) for info in infos]


def _resolve_and_validate_addresses(
    hostname: str,
    port: int,
    *,
    allow_local_targets: bool,
    scheme: str,
) -> list[str]:
    if "%" in hostname:
        raise UnsafeEndpointError(f"IPv6 zone IDs in host are not supported: {hostname}")
    if allow_local_targets and scheme != "http":
        return []
    try:
        ip_literal = ipaddress.ip_address(hostname)
    except ValueError:
        raw_candidates = _getaddrinfo_or_raise(hostname, port)
    else:
        raw_candidates = [str(ip_literal)]

    validated: list[str] = []
    for raw_addr in raw_candidates:
        has_zone = "%" in raw_addr
        addr_str = raw_addr.split("%", 1)[0]
        resolved = ipaddress.ip_address(addr_str)
        if has_zone and not resolved.is_link_local:
            raise UnsafeEndpointError(f"Unexpected IPv6 zone ID on address: {raw_addr}")
        if not allow_local_targets and _is_disallowed_ip(resolved):
            raise UnsafeEndpointError(
                f"Blocked non-public resolved address for host {hostname}: {resolved}"
            )
        if scheme == "http" and not _is_local_http_ip(resolved):
            raise UnsafeEndpointError("Plaintext HTTP is only allowed for local addresses")
        validated.append(raw_addr if resolved.is_link_local and has_zone else str(resolved))
    return validated


def _check_resolved_host(
    hostname: str,
    port: int,
    *,
    allow_local_targets: bool,
    scheme: str = "https",
) -> None:
    _resolve_and_validate_addresses(
        hostname,
        port,
        allow_local_targets=allow_local_targets,
        scheme=scheme,
    )


def validate_endpoint_url(
    raw_url: str,
    *,
    allow_local_targets: bool = False,
    allow_credentials_in_url: bool = False,
    resolve_dns: bool = True,
) -> str:
    """Validate scheme, credentials policy, and IP safety for remote endpoints."""
    parsed = urllib.parse.urlsplit(raw_url)
    scheme = parsed.scheme.lower()
    if scheme not in ("https", "http"):
        raise UnsafeEndpointError(f"Unsupported URL scheme: {scheme!r}")
    if scheme == "http" and not allow_local_targets:
        raise UnsafeEndpointError("Plaintext HTTP requires allow_local_targets=True")
    if (parsed.username is not None or parsed.password is not None) and not (
        allow_credentials_in_url
    ):
        raise UnsafeEndpointError(f"Credentials in URL are rejected for {redact_url(raw_url)}")
    hostname = parsed.hostname
    if not hostname:
        raise UnsafeEndpointError(f"Missing hostname in URL: {redact_url(raw_url)}")
    if "%" in hostname:
        raise UnsafeEndpointError(f"IPv6 zone IDs in host are not supported: {hostname}")
    port = _parse_port(parsed, scheme)
    if resolve_dns:
        _check_resolved_host(
            hostname,
            port,
            allow_local_targets=allow_local_targets,
            scheme=scheme,
        )
    return raw_url


_SENSITIVE_REDIRECT_HEADERS = frozenset({"authorization", "proxy-authorization", "cookie"})


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Block POST/PUT redirects and re-validate GET redirect targets."""

    def __init__(self, *, allow_local_targets: bool) -> None:
        self._allow_local_targets = allow_local_targets

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request:
        method = req.get_method().upper()
        if method in ("POST", "PUT", "PATCH", "DELETE"):
            raise UnsafeEndpointError(
                f"Refusing HTTP {code} redirect for mutating request ({method})"
            )
        resolved_newurl = urllib.parse.urljoin(req.full_url, newurl)
        old_parsed = urllib.parse.urlsplit(req.full_url)
        new_parsed = urllib.parse.urlsplit(resolved_newurl)
        if old_parsed.scheme.lower() == "https" and new_parsed.scheme.lower() != "https":
            raise UnsafeEndpointError(
                f"Refusing HTTPS downgrade redirect to {redact_url(resolved_newurl)}"
            )
        # Validate scheme/port/credentials here; _PinState resolves and validates DNS once per hop.
        validate_endpoint_url(
            resolved_newurl,
            allow_local_targets=self._allow_local_targets,
            resolve_dns=False,
        )
        redirected = super().redirect_request(req, fp, code, msg, headers, resolved_newurl)
        if redirected is None:
            raise UnsafeEndpointError(f"Disallowed redirect to {redact_url(resolved_newurl)}")
        if _effective_origin(old_parsed) != _effective_origin(new_parsed):
            for hdr_map in (redirected.headers, redirected.unredirected_hdrs):
                for key in list(hdr_map):
                    if key.lower() in _SENSITIVE_REDIRECT_HEADERS:
                        del hdr_map[key]
        return redirected


def resolve_pinned_address(raw_url: str, *, allow_local_targets: bool = False) -> str:
    """Validate ``raw_url`` and return one resolved IP to pin the connection to.

    Closes the DNS-rebinding window between validation and connect. Plaintext
    HTTP is only accepted when every resolved address is in _LOCAL_HTTP_NETS.
    """
    validate_endpoint_url(raw_url, allow_local_targets=allow_local_targets, resolve_dns=False)
    parsed = urllib.parse.urlsplit(raw_url)
    scheme = parsed.scheme.lower()
    hostname = parsed.hostname or ""
    port = _parse_port(parsed, scheme)
    addrs = _resolve_and_validate_addresses(
        hostname,
        port,
        allow_local_targets=allow_local_targets,
        scheme=scheme,
    )
    if addrs:
        return addrs[0]
    # allow_local_targets=True with https skipped DNS above; resolve one address to pin.
    try:
        return str(ipaddress.ip_address(hostname))
    except ValueError:
        return _getaddrinfo_or_raise(hostname, port)[0]


class _PinState:
    """Consumes one pre-validated IP on hop 1 and re-resolves/re-pins every subsequent hop."""

    def __init__(self, initial_address: str | None, *, allow_local_targets: bool) -> None:
        self._initial_address = initial_address
        self._allow_local_targets = allow_local_targets

    def resolve_for(self, req: urllib.request.Request) -> str:
        if self._initial_address is not None:
            addr = self._initial_address
            self._initial_address = None
            return addr
        return resolve_pinned_address(req.full_url, allow_local_targets=self._allow_local_targets)


class _PinnedHTTPConnection(http.client.HTTPConnection):
    pinned_address: str = ""
    source_address: tuple[str, int] | None

    def connect(self) -> None:
        self.sock = socket.create_connection(
            (self.pinned_address, self.port), self.timeout, self.source_address
        )


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    pinned_address: str = ""
    source_address: tuple[str, int] | None

    def connect(self) -> None:
        sock = socket.create_connection(
            (self.pinned_address, self.port), self.timeout, self.source_address
        )
        try:
            context: ssl.SSLContext | None = getattr(self, "_context", None)
            if context is None:
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                context.minimum_version = ssl.TLSVersion.TLSv1_2
                context.load_default_certs()
            else:
                min_ver = context.minimum_version
                if not isinstance(min_ver, int) or min_ver < ssl.TLSVersion.TLSv1_2:
                    context.minimum_version = ssl.TLSVersion.TLSv1_2
            self.sock = context.wrap_socket(sock, server_hostname=self.host)
        except BaseException:
            sock.close()
            raise


class _PinnedHandlerMixin:
    def _init_pin_state(
        self,
        address: str | None,
        *,
        allow_local_targets: bool,
        pin_state: _PinState | None,
    ) -> None:
        self._pin_state = (
            pin_state
            if pin_state is not None
            else _PinState(address, allow_local_targets=allow_local_targets)
        )

    def _pin_for(self, req: urllib.request.Request) -> str:
        return self._pin_state.resolve_for(req)


class _PinnedHTTPHandler(_PinnedHandlerMixin, urllib.request.HTTPHandler):
    def __init__(
        self,
        address: str | None = None,
        *,
        allow_local_targets: bool = False,
        pin_state: _PinState | None = None,
    ) -> None:
        urllib.request.HTTPHandler.__init__(self)
        self._init_pin_state(address, allow_local_targets=allow_local_targets, pin_state=pin_state)

    def http_open(self, req: urllib.request.Request) -> http.client.HTTPResponse:
        address = self._pin_for(req)

        class _Conn(_PinnedHTTPConnection):
            pinned_address = address

        return self.do_open(_Conn, req)


class _PinnedHTTPSHandler(_PinnedHandlerMixin, urllib.request.HTTPSHandler):
    def __init__(
        self,
        address: str | None = None,
        *,
        allow_local_targets: bool = False,
        pin_state: _PinState | None = None,
    ) -> None:
        urllib.request.HTTPSHandler.__init__(self)
        self._init_pin_state(address, allow_local_targets=allow_local_targets, pin_state=pin_state)

    def https_open(self, req: urllib.request.Request) -> http.client.HTTPResponse:
        address = self._pin_for(req)

        class _Conn(_PinnedHTTPSConnection):
            pinned_address = address

        return self.do_open(_Conn, req, context=getattr(self, "_context", None))


class _RejectNonHttpHandler(
    urllib.request.FileHandler,
    urllib.request.FTPHandler,
    urllib.request.DataHandler,
):
    """Replace urllib default file:, ftp:, and data: handlers on safe openers."""

    handler_order = 0

    def file_open(self, req: urllib.request.Request) -> Any:
        raise UnsafeEndpointError("Unsupported URL scheme: 'file'")

    def ftp_open(self, req: urllib.request.Request) -> Any:
        raise UnsafeEndpointError("Unsupported URL scheme: 'ftp'")

    def data_open(self, req: urllib.request.Request) -> Any:
        raise UnsafeEndpointError("Unsupported URL scheme: 'data'")


def build_safe_opener(
    *, allow_local_targets: bool = False, pinned_address: str | None = None
) -> urllib.request.OpenerDirector:
    """Create a urllib opener enforcing safe redirect, proxy isolation, and SSRF validation.

    Always pins connections to a validated IP (re-resolving and re-pinning on
    every redirect hop) while keeping Host header and TLS SNI on the hostname.
    """
    pin_state = _PinState(pinned_address, allow_local_targets=allow_local_targets)
    handlers: list[Any] = [
        urllib.request.ProxyHandler({}),
        _RejectNonHttpHandler(),
        _SafeRedirectHandler(allow_local_targets=allow_local_targets),
        _PinnedHTTPHandler(allow_local_targets=allow_local_targets, pin_state=pin_state),
        _PinnedHTTPSHandler(allow_local_targets=allow_local_targets, pin_state=pin_state),
    ]
    return urllib.request.build_opener(*handlers)
