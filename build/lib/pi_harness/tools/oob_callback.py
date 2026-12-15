"""Out-of-band (OOB) callback receiver for authorized, air-gapped sandboxes.

This is a *listener* used to observe whether a local, authorized target made a
network callback (blind SSRF/XXE/RCE style detection). It is deliberately not a
payload generator: it never constructs requests to a target, never performs
network egress, and always answers with a fixed ``200 OK`` and no dynamic body.

Safety defaults:

* Binds to ``127.0.0.1:8888`` only. ``0.0.0.0`` / ``::`` binds require both
  ``allow_external=True`` and an explicit client IP allowlist, and emit a loud
  warning.
* Only sanitized path, method, UTC timestamp, and truncated, non-sensitive
  headers are retained. Credential-shaped values are redacted by
  :func:`pi_harness.sanitizer.sanitize_untrusted`.
* The advertised endpoint is ``http://oob.internal:8888`` (use a local hosts
  entry in an isolated sandbox); the process itself contacts nothing.
"""

from __future__ import annotations

import argparse
import http.client
import ipaddress
import json
import sys
import threading
import warnings
from dataclasses import dataclass, field
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import urlsplit

__all__ = ["DEFAULT_CALLBACK_URL", "OOBConfig", "OOBReceiver"]

DEFAULT_CALLBACK_URL = "http://oob.internal:8888"

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})
_WILDCARD_HOSTS = frozenset({"0.0.0.0", "::", ""})
_KNOWN_METHODS = frozenset(
    {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE"}
)
_SENSITIVE_HEADER_PARTS = (
    "authorization",
    "cookie",
    "set-cookie",
    "token",
    "secret",
    "password",
    "api-key",
    "apikey",
)


def _sanitize(text: str) -> str:
    """Sanitize untrusted text, with a bootstrap for direct-script execution."""
    try:
        from pi_harness.sanitizer import sanitize_untrusted
    except ModuleNotFoundError:  # direct-script execution
        sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
        from pi_harness.sanitizer import sanitize_untrusted
    return sanitize_untrusted(text).text


def _clip(text: str, limit: int) -> str:
    clean = _sanitize(text)
    return clean if len(clean) <= limit else clean[:limit]


@dataclass(frozen=True)
class OOBConfig:
    """Bind and retention policy for the callback receiver."""

    host: str = "127.0.0.1"
    port: int = 8888
    allow_external: bool = False
    allowlist: tuple[str, ...] = field(default_factory=tuple)
    max_hits: int = 500
    max_path_chars: int = 256
    max_header_chars: int = 256
    max_headers: int = 16

    def __post_init__(self) -> None:
        # Fail closed at construction time: unsafe binds must never be created.
        self.validate()

    @property
    def endpoint(self) -> str:
        """The advertised (sandbox-local) callback URL."""
        if self.port == 8888:
            return DEFAULT_CALLBACK_URL
        return f"http://oob.internal:{self.port}"

    def validate(self) -> None:
        if not 0 <= self.port <= 65535:
            raise ValueError("port must be between 0 and 65535")
        if self.max_hits <= 0 or self.max_path_chars <= 0 or self.max_header_chars <= 0:
            raise ValueError("retention limits must be positive")
        if self.max_headers < 0:
            raise ValueError("max_headers must be non-negative")
        host = self.host.strip().lower()
        if self.allow_external:
            if not self.allowlist:
                raise ValueError(
                    "allow_external=True requires an explicit allowlist of client IPs"
                )
            for entry in self.allowlist:
                try:
                    ipaddress.ip_address(entry)
                except ValueError as exc:
                    raise ValueError(f"invalid allowlist IP: {entry}") from exc
            if host in _WILDCARD_HOSTS or host not in _LOOPBACK_HOSTS:
                warnings.warn(
                    "OOBReceiver is binding a NON-LOOPBACK interface "
                    f"({self.host!r}) with client allowlist {self.allowlist!r}. "
                    "Use only inside an isolated, authorized sandbox.",
                    RuntimeWarning,
                    stacklevel=2,
                )
        elif host in _WILDCARD_HOSTS or host not in _LOOPBACK_HOSTS:
            raise ValueError(
                "non-loopback binds require allow_external=True and an explicit allowlist"
            )


class OOBReceiver:
    """Record sanitized metadata for inbound loopback callbacks.

    Example:
        >>> receiver = OOBReceiver()  # doctest: +SKIP
        >>> with receiver:  # doctest: +SKIP
        ...     print(receiver.endpoint)
    """

    def __init__(self, config: OOBConfig | None = None) -> None:
        self.config = config or OOBConfig()
        self.config.validate()
        self._hits: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def endpoint(self) -> str:
        return self.config.endpoint

    @property
    def bound_port(self) -> int:
        """Actual bound port (useful when configured with port=0)."""
        if self._server is None:
            raise RuntimeError("receiver is not running")
        return int(self._server.server_address[1])

    def _client_allowed(self, client_ip: str) -> bool:
        if not self.config.allow_external:
            return True  # loopback bind already restricts clients
        try:
            address = ipaddress.ip_address(client_ip)
        except ValueError:
            return False
        return any(address == ipaddress.ip_address(ip) for ip in self.config.allowlist)

    def record(
        self,
        method: str,
        path: str,
        headers: Iterable[tuple[str, str]],
        client_ip: str = "",
    ) -> dict[str, Any]:
        """Store one sanitized hit and return the stored record."""
        if not self._client_allowed(client_ip):
            raise PermissionError("client is not in the allowlist")
        safe_method = method.upper() if method.upper() in _KNOWN_METHODS else "UNKNOWN"
        # The query string is retained because probe markers are commonly placed
        # there, but sanitization redacts credential-shaped substrings.
        hit: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "method": safe_method,
            "path": _clip(path or "/", self.config.max_path_chars),
            "headers": {},
        }
        for name, value in headers:
            lowered = name.lower()
            if any(part in lowered for part in _SENSITIVE_HEADER_PARTS):
                continue
            if len(hit["headers"]) >= self.config.max_headers:
                hit["headers"]["truncated"] = "true"
                break
            hit["headers"][_clip(name, 64)] = _clip(value, self.config.max_header_chars)
        with self._lock:
            self._hits.append(hit)
            if len(self._hits) > self.config.max_hits:
                del self._hits[: len(self._hits) - self.config.max_hits]
        return hit

    def start(self) -> "OOBReceiver":
        """Start the background HTTP listener; idempotent while running."""
        self.config.validate()
        if self._server is not None:
            return self
        handler = _make_handler(self)
        server = ThreadingHTTPServer((self.config.host, self.config.port), handler)
        server.daemon_threads = True
        thread = threading.Thread(
            target=server.serve_forever,
            kwargs={"poll_interval": 0.1},
            name="pi-harness-oob",
            daemon=True,
        )
        self._server, self._thread = server, thread
        try:
            thread.start()
        except BaseException:
            server.server_close()
            self._server, self._thread = None, None
            raise
        return self

    def stop(self) -> None:
        """Stop the listener; safe to call more than once."""
        server, thread = self._server, self._thread
        if server is None:
            return
        server.shutdown()
        server.server_close()
        if thread is not None:
            thread.join(timeout=5)
        self._server, self._thread = None, None

    def hits(self) -> list[dict[str, Any]]:
        """Return a snapshot copy of all recorded (sanitized) hits."""
        with self._lock:
            return [
                {**hit, "headers": dict(hit["headers"])} for hit in self._hits
            ]

    def export_json(self) -> str:
        """Serialize endpoint metadata and hits as deterministic JSON."""
        return json.dumps(
            {
                "endpoint": self.endpoint,
                "hit_count": len(self.hits()),
                "hits": self.hits(),
            },
            indent=2,
            sort_keys=True,
        )

    def __enter__(self) -> "OOBReceiver":
        return self.start()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()


def _make_handler(owner: OOBReceiver) -> type[BaseHTTPRequestHandler]:
    """Create a request handler bound to one receiver instance."""

    class _Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "pi-harness-oob/1.0"
        sys_version = ""

        def log_message(self, fmt: str, *args: Any) -> None:
            return  # never log untrusted request lines to stderr

        def _reply(self, status: int = 200) -> None:
            body = b"OK" if status == 200 else b""
            self.send_response(status)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            if body and self.command != "HEAD":
                self.wfile.write(body)

        def _handle(self) -> None:
            peer = self.client_address[0] if self.client_address else ""
            # Ignore the URL fragment; sanitization of the path happens in
            # OOBReceiver.record.
            path = urlsplit(self.path).path + (
                ("?" + urlsplit(self.path).query) if "?" in self.path else ""
            )
            try:
                owner.record(
                    self.command,
                    path,
                    list(self.headers.items()),
                    client_ip=peer,
                )
            except PermissionError:
                self._reply(403)
                return
            self._reply(200)

        do_GET = _handle
        do_POST = _handle
        do_PUT = _handle
        do_PATCH = _handle
        do_DELETE = _handle
        do_HEAD = _handle
        do_OPTIONS = _handle
        do_TRACE = _handle

    return _Handler


def _demo(config: OOBConfig) -> int:
    """Start the receiver, issue one loopback GET, and print captured hits."""
    with OOBReceiver(config) as receiver:
        port = receiver.bound_port
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            connection.request(
                "GET",
                "/probe?marker=demo",
                headers={"User-Agent": "pi-harness-oob-demo", "X-Test": "harness"},
            )
            response = connection.getresponse()
            status = response.status
            body = response.read(64).decode("utf-8", errors="replace")
        finally:
            connection.close()
        print(
            json.dumps(
                {
                    "endpoint": receiver.endpoint,
                    "demo_response": {"status": status, "body": body},
                    "hits": receiver.hits(),
                },
                indent=2,
                sort_keys=True,
            )
        )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Listen for OOB callbacks on a loopback address (metadata only)."
    )
    parser.add_argument("--host", default="127.0.0.1", help="bind host (loopback by default)")
    parser.add_argument("--port", type=int, default=8888, help="bind port (0 = ephemeral)")
    parser.add_argument(
        "--allow-external",
        action="store_true",
        help="permit a non-loopback bind (requires --allow-ip; warns loudly)",
    )
    parser.add_argument(
        "--allow-ip",
        action="append",
        default=[],
        metavar="IP",
        help="explicit client IP allowlist entry (repeatable)",
    )
    parser.add_argument("--demo", action="store_true", help="simulate one loopback GET")
    parser.add_argument("--serve", action="store_true", help="serve until interrupted")
    parser.add_argument("--json-file", default=None, help="write exported hits to this file")
    args = parser.parse_args(argv)

    config = OOBConfig(
        host=args.host,
        port=args.port,
        allow_external=args.allow_external,
        allowlist=tuple(args.allow_ip),
    )
    try:
        if args.demo:
            return _demo(config)
        if args.serve:
            receiver = OOBReceiver(config).start()
            print(f"listening on {receiver.endpoint} (bind {config.host}:{receiver.bound_port})")
            try:
                threading.Event().wait(3600)
            except KeyboardInterrupt:
                pass
            finally:
                receiver.stop()
                if args.json_file:
                    Path(args.json_file).write_text(
                        receiver.export_json(), encoding="utf-8"
                    )
            return 0
        parser.print_help()
        return 0
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
