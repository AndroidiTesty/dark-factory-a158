"""HTTP entry point of the Exposure stage-4 service (Python 3.12 standard library only).

Environment:
  PORT               port to bind (default 8080)
  EXPOSURE_DATA_DIR  folder for the journal (default ./data next to this file)
  EXPOSURE_POLICY    "start" plays the §14 starting policy, for baseline measurement only;
                     anything else (the default) uses the improved planner
"""
from __future__ import annotations

import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from service import Service

HERE = os.path.dirname(os.path.abspath(__file__))
MAX_BODY = 64 * 1024 * 1024


class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 256
    allow_reuse_address = True


def make_handler(service: Service):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "exposure/1"

        def log_message(self, *args):  # quiet
            pass

        def _serve(self, method: str) -> None:
            length = self.headers.get("Content-Length")
            raw = b""
            try:
                size = int(length) if length else 0
            except ValueError:
                size = -1
            if size < 0 or size > MAX_BODY:
                self._send(422, {"error": {"code": "validation_failed",
                                           "message": "bad Content-Length"}}, close=True)
                return
            if size:
                raw = self.rfile.read(size)
            headers = {k.lower(): v for k, v in self.headers.items()}
            try:
                status, body = service.handle(method, self.path, headers, raw)
            except Exception as error:  # pylint: disable=broad-exception-caught
                status, body = 500, {"error": {"code": "internal", "message": str(error)[:200]}}
            self._send(status, body)

        def _send(self, status: int, body, close: bool = False) -> None:
            if isinstance(body, str):          # the dashboard page
                data, kind = body.encode("utf-8"), "text/html; charset=utf-8"
            else:
                data = b"" if body is None else json.dumps(body, separators=(",", ":")).encode()
                kind = "application/json"
            self.send_response(status)
            if body is not None:
                self.send_header("Content-Type", kind)
                if isinstance(body, str):
                    self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(data)))
            if close:
                self.send_header("Connection", "close")
                self.close_connection = True
            self.end_headers()
            if data:
                self.wfile.write(data)

        def do_GET(self):  # pylint: disable=invalid-name
            self._serve("GET")

        def do_POST(self):  # pylint: disable=invalid-name
            self._serve("POST")

        def do_PUT(self):  # pylint: disable=invalid-name
            self._serve("PUT")

        def do_DELETE(self):  # pylint: disable=invalid-name
            self._serve("DELETE")

        def do_PATCH(self):  # pylint: disable=invalid-name
            self._serve("PATCH")

    return Handler


def main() -> None:
    port = int(os.environ.get("PORT", "8080"))
    data_dir = os.environ.get("EXPOSURE_DATA_DIR") or os.path.join(HERE, "data")
    policy = "start" if os.environ.get("EXPOSURE_POLICY", "").strip().lower() == "start" \
        else "improved"
    service = Service(data_dir, policy)
    server = Server(("0.0.0.0", port), make_handler(service))
    print(f"exposure stage-4 listening on {port} (policy={policy}, data={data_dir})",
          file=sys.stderr, flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
