"""A minimal MCP server for the benchmark (stdio).

Raw JSON-RPC, one message per line. ``tools/call`` returns a text result of
``arguments.result_bytes`` bytes (default 1024), built from cached bytes so the
server's own cost does not grow with the size beyond the copy. It does not
touch the disk. The same server runs in the direct and the through arm.
"""

from __future__ import annotations

import json
import sys

TOOLS = [{"name": "search", "description": "search", "inputSchema": {"type": "object"}}]


def main() -> None:
    out = sys.stdout.buffer
    cache: dict[int, bytes] = {}
    for line in sys.stdin.buffer:
        line = line.strip()
        if not line:
            continue
        msg = json.loads(line)
        if not isinstance(msg, dict) or "id" not in msg:
            continue
        method = msg.get("method")
        ident = json.dumps(msg["id"]).encode()
        if method == "tools/call":
            n = int((msg.get("params") or {}).get("arguments", {}).get("result_bytes", 1024))
            body = cache.get(n)
            if body is None:
                body = (b'"result":{"content":[{"type":"text","text":"' + b"x" * n
                        + b'"}],"isError":false}}\n')
                cache[n] = body
            out.write(b'{"jsonrpc":"2.0","id":' + ident + b"," + body)
        elif method == "initialize":
            out.write(b'{"jsonrpc":"2.0","id":' + ident + b',"result":{"protocolVersion":'
                      b'"2025-06-18","capabilities":{"tools":{}},"serverInfo":{"name":"bench",'
                      b'"version":"0"}}}\n')
        elif method == "tools/list":
            out.write(b'{"jsonrpc":"2.0","id":' + ident + b',"result":{"tools":'
                      + json.dumps(TOOLS).encode() + b"}}\n")
        else:
            out.write(b'{"jsonrpc":"2.0","id":' + ident + b',"result":{}}\n')
        out.flush()


if __name__ == "__main__":
    main()
