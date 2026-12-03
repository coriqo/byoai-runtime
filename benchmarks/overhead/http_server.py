"""A minimal MCP-over-HTTP server for the benchmark (JSON replies, keep-alive).

Usage: python http_server.py PORT. Same reply shape as bench_server.py.
Threaded so concurrent clients are served; HTTP/1.1 keep-alive.
"""

from __future__ import annotations

import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_args):  # silence
        pass

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        msg = json.loads(self.rfile.read(length) or b"{}")
        method = msg.get("method")
        if method == "tools/call":
            n = int((msg.get("params") or {}).get("arguments", {}).get("result_bytes", 1024))
            result = {"content": [{"type": "text", "text": "x" * n}], "isError": False}
        elif method == "initialize":
            result = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
                      "serverInfo": {"name": "bench", "version": "0"}}
        else:
            result = {}
        body = json.dumps({"jsonrpc": "2.0", "id": msg.get("id"), "result": result}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 128


if __name__ == "__main__":
    Server(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
