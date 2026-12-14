"""HTTP front end: a threaded stdlib server in front of `core.Service`."""
from __future__ import annotations

import gc
import os
import time
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .core import Service

MAX_BODY = 256 * 1024 * 1024


class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 256
    allow_reuse_address = False


def make_handler(service: Service):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "exposure"
        sys_version = ""

        def log_message(self, *_args):  # quiet
            pass

        def _body(self) -> bytes | None:
            if "chunked" in (self.headers.get("Transfer-Encoding") or "").lower():
                chunks = []
                while True:
                    line = self.rfile.readline(65537)
                    size = int(line.split(b";")[0].strip() or b"0", 16)
                    if size == 0:
                        while self.rfile.readline(65537) not in (b"\r\n", b"\n", b""):
                            pass
                        return b"".join(chunks)
                    chunks.append(self.rfile.read(size))
                    self.rfile.readline(65537)
            length = self.headers.get("Content-Length")
            if not length:
                return b""
            n = int(length)
            if n < 0 or n > MAX_BODY:
                return None
            return self.rfile.read(n)

        def _serve(self):
            try:
                body = self._body()
            except (ValueError, OSError):
                body = None
            if body is None:
                self._send(422,
                           b'{"error":{"code":"validation_failed","message":"bad body"}}')
                self.close_connection = True
                return
            try:
                resp = service.handle(self.command, self.path, self.headers, body)
                status, text, ctype = resp.status, resp.text, resp.content_type
                data = text.encode("utf-8") if text is not None else b""
            except Exception as e:  # pylint: disable=broad-exception-caught
                status, ctype = 500, "application/json"
                data = ('{"error":{"code":"internal","message":%s}}'
                        % __import__("json").dumps(str(e)[:200])).encode()
            self._send(status, data, ctype)

        def _send(self, status: int, data: bytes, ctype: str = "application/json"):
            self.send_response(status)
            if status != 204:
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            if status != 204 and data:
                self.wfile.write(data)

        do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = _serve

    return Handler


def tune_gc() -> None:
    """The state is hundreds of thousands of long-lived dicts; full collections over them
    take long enough to stall every request in flight. Collect young objects often, old
    ones rarely, and keep what exists at start out of collections altogether."""
    gc.collect()
    gc.freeze()
    gc.set_threshold(20000, 50, 1000)
    if os.environ.get("DEBUG_GC"):
        started = {}

        def watch(phase, info):
            if phase == "start":
                started["t"] = time.perf_counter()
            elif info["generation"] == 2:
                print(f"gc gen2 {1000 * (time.perf_counter() - started['t']):.1f} ms",
                      flush=True)
        gc.callbacks.append(watch)


def main() -> None:
    port = int(os.environ.get("PORT", "8080"))
    data_dir = os.environ.get("DATA_DIR", os.path.join(os.getcwd(), "data"))
    mode = os.environ.get("PLANNER", "default")
    service = Service(data_dir, mode)
    tune_gc()
    httpd = Server((os.environ.get("HOST", "0.0.0.0"), port), make_handler(service))
    print(f"exposure listening on {port} (data {data_dir}, planner {mode})", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    sys.exit(0)


if __name__ == "__main__":
    main()
