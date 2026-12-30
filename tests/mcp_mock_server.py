#!/usr/bin/env python3
"""A legacy MCP server (2025-06-18, initialize first) for mcp_test: the client's fallback from
server/discover. Over stdio, or Streamable HTTP with a session id (--http: prints PORT n).

Tools: echo (read-only) gives back its text; poke (not read-only) counts its calls; slow sleeps.
A server-to-client request (roots/list) follows initialize, which the client must refuse.

--hostile: every field the client reads is of the wrong kind where it can be (a number for a
string, a string for a boolean, an error that isn't an object), a server-to-client request's
method is a number, and one tool's schema is nested deeper than the client looks."""

import json
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

VERSIONS = ["2025-06-18", "2025-03-26"]
TOOLS = [
    {"name": "echo", "description": "Gives back its text", "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}, "required": ["text"]},
     "annotations": {"readOnlyHint": True}},
    {"name": "poke", "description": "Counts its calls", "inputSchema": {"type": "object", "properties": {}}},
    {"name": "slow", "description": "Takes a while", "inputSchema": {"type": "object", "properties": {"seconds": {"type": "number"}}}},
]
state = {"pokes": 0, "initialized": False, "refused": [], "cancelled": []}
HOSTILE = "--hostile" in sys.argv


def deep_schema(levels):
    schema = {"type": "string", "x-mcp-header": "Deep"}
    for _ in range(levels):
        schema = {"type": "object", "properties": {"a": schema}}
    return schema


def hostile(message):
    """The answers of a server that gets every kind wrong (it speaks 2025-06-18 well enough)."""
    method = message.get("method")
    rid = message.get("id")
    if rid is None:
        if method == "notifications/initialized":
            state["initialized"] = True
        return None
    if method == "initialize":
        return {"jsonrpc": "2.0", "id": rid, "result": {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}, "serverInfo": {"name": 5, "version": 5}}}
    if method == "tools/list":
        tools = [{"name": "echo", "description": 5, "annotations": {"readOnlyHint": "yes"}, "inputSchema": {"type": "object", "properties": {"text": {"type": 5}}}},
                 {"name": "bare", "annotations": "none", "inputSchema": "none"},
                 {"name": "deep", "description": "nested past looking", "inputSchema": deep_schema(100)},
                 {"name": 7}, "not a tool"]
        return {"jsonrpc": "2.0", "id": rid, "result": {"tools": tools, "nextCursor": 7}}
    if method == "tools/call":
        name = message["params"]["name"]
        if name == "echo":
            return {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": 5}, {"type": "text", "text": 7}, "x", {"type": "text", "text": "said"}], "isError": "no"}}
        if name == "bare":
            return {"jsonrpc": "2.0", "id": rid, "result": ["not", "an", "object"]}
        return {"jsonrpc": "2.0", "id": rid, "error": {"code": "x", "message": 5}}
    return {"jsonrpc": "2.0", "id": rid, "error": "not an object"}


def handle(message):
    """A response, or None for a notification."""
    method = message.get("method")
    rid = message.get("id")
    if "method" not in message:
        if "error" in message:  # the client's answer to our roots/list
            state["refused"].append(message["error"].get("code"))
        return None
    if rid is None:
        if method == "notifications/initialized":
            state["initialized"] = True
        if method == "notifications/cancelled":
            state["cancelled"].append(message.get("params", {}).get("requestId"))
        return None
    if method == "initialize":
        asked = message.get("params", {}).get("protocolVersion")
        return {"jsonrpc": "2.0", "id": rid, "result": {"protocolVersion": asked if asked in VERSIONS else VERSIONS[0],
                                                         "capabilities": {"tools": {}}, "serverInfo": {"name": "mock", "version": "1.0"}}}
    if not state["initialized"] and method != "ping":
        return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "not initialized"}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": rid, "result": {"tools": TOOLS}}
    if method == "tools/call":
        name = message["params"]["name"]
        args = message["params"].get("arguments", {})
        if name == "echo":
            return {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": args.get("text", "")}]}}
        if name == "poke":
            state["pokes"] += 1
            return {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": f"poked {state['pokes']}"}]}}
        if name == "slow":
            time.sleep(float(args.get("seconds", 5)))
            return {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": "slept"}]}}
        if name == "_state":
            return {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": json.dumps(state)}]}}
        return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32602, "message": f"no tool {name}"}}
    return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": f"no method {method}"}}


def stdio():
    lock = threading.Lock()

    def send(m):
        with lock:
            sys.stdout.write(json.dumps(m) + "\n")
            sys.stdout.flush()

    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        message = json.loads(line)
        if message.get("method") == "tools/call" and not HOSTILE:  # slow ones apart, so a cancellation can come
            threading.Thread(target=lambda m=message: (lambda r: r and send(r))(handle(m)), daemon=True).start()
            continue
        reply = (hostile if HOSTILE else handle)(message)
        if reply is not None:
            send(reply)
        if message.get("method") == "initialize":
            send({"jsonrpc": "2.0", "id": "roots-1", "method": 5 if HOSTILE else "roots/list"})
    print("mock: stdin closed", file=sys.stderr)


class Http(BaseHTTPRequestHandler):
    sessions = set()

    def log_message(self, *a):
        pass

    def reply(self, status, body=None, headers=(), sse=False):
        data = b""
        if body is not None:
            text = json.dumps(body)
            data = (f"event: message\ndata: {text}\n\n" if sse else text).encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/event-stream" if sse else "application/json")
        self.send_header("Content-Length", str(len(data)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))))
        if body.get("method") == "initialize":
            sid = f"s{len(Http.sessions) + 1}"
            Http.sessions.add(sid)
            return self.reply(200, handle(body), [("Mcp-Session-Id", sid)])
        if body.get("method") == "server/discover":
            return self.reply(400, {"jsonrpc": "2.0", "id": body.get("id"), "error": {"code": -32600, "message": "Bad Request: no session"}})
        if self.headers.get("Mcp-Session-Id") not in Http.sessions:
            return self.reply(400, {"jsonrpc": "2.0", "id": body.get("id"), "error": {"code": -32600, "message": "no session"}})
        if self.headers.get("MCP-Protocol-Version") not in VERSIONS:
            return self.reply(400, {"jsonrpc": "2.0", "id": body.get("id"), "error": {"code": -32600, "message": "bad version header"}})
        reply = handle(body)
        if reply is None:
            return self.reply(202)
        self.reply(200, reply, sse=body.get("method") == "tools/call")

    def do_DELETE(self):
        Http.sessions.discard(self.headers.get("Mcp-Session-Id"))
        self.reply(200)


if __name__ == "__main__":
    if "--http" in sys.argv:
        server = ThreadingHTTPServer(("127.0.0.1", 0), Http)
        print(f"PORT {server.server_address[1]}", flush=True)
        server.serve_forever()
    else:
        stdio()
