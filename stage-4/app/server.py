"""The HTTP transport: one thread per request, one answer each (spec §4)."""
from __future__ import annotations

import json
import os
import sys
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, urlsplit

from .api import Api, Failure
from .model import Store

MAX_BODY = 64 * 1024 * 1024      # a reset or an import of the largest fleet is far smaller


class Server(ThreadingHTTPServer):
    """A threaded server whose listen queue holds the spec's 50 requests in flight (§2)."""

    daemon_threads = True
    request_queue_size = 256


class Handler(BaseHTTPRequestHandler):
    """Answers every request through `Api`, in the spec's error envelope."""

    protocol_version = "HTTP/1.1"
    server_version = "Exposure/4"
    # Headers and body are two small writes; without this a kept-alive connection waits
    # for a delayed ACK between them (about 40 ms per request).
    disable_nagle_algorithm = True
    sys_version = ""

    def do_GET(self):  # noqa: N802 - the name BaseHTTPRequestHandler dispatches on
        self._serve("GET")

    def do_POST(self):  # noqa: N802
        self._serve("POST")

    def _serve(self, method: str) -> None:
        try:
            raw = self._body()
            parts = urlsplit(self.path)
            status, payload = self.server.api.handle(
                method, parts.path, self._query(parts.query), self.headers, raw)
        except Failure as refusal:
            status, payload = refusal.status, refusal.body
        except Exception:  # pylint: disable=broad-exception-caught
            traceback.print_exc(file=sys.stderr)
            status = 500
            payload = {"error": {"code": "internal", "message": "the request could not be served"}}
        self._answer(status, payload)

    @staticmethod
    def _query(text: str) -> dict:
        """The query parameters. A blank `as_of` or `known` stays present so the API refuses
        it; every other blank parameter is absent, as it was in the earlier stages."""
        query = {}
        for name, value in parse_qsl(text, keep_blank_values=True):
            if value != "" or name in ("as_of", "known"):
                query[name] = value
        return query

    def _body(self) -> bytes:
        length = self.headers.get("Content-Length")
        if length is None:
            return b""
        try:
            wanted = int(length)
        except ValueError:
            raise Failure(422, "validation_failed", "Content-Length is not a number") from None
        if wanted < 0 or wanted > MAX_BODY:
            raise Failure(422, "validation_failed", "the body is too large")
        return self.rfile.read(wanted) if wanted else b""

    def _answer(self, status: int, payload) -> None:
        if isinstance(payload, str):
            body = payload.encode("utf-8")
            kind = "text/html; charset=utf-8"
        else:
            body = b"" if payload is None else json.dumps(payload).encode("utf-8")
            kind = "application/json"
        self.send_response(status)
        if body:
            self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def log_message(self, fmt: str, *args) -> None:  # noqa: A003 - silence per-request noise
        if os.environ.get("EXPOSURE_LOG"):
            super().log_message(fmt, *args)


def serve(port: int, state_dir: str) -> None:
    """Serve on `port`, keeping state in `state_dir`."""
    server = Server(("0.0.0.0", port), Handler)
    server.api = Api(Store(state_dir))
    server.serve_forever()
