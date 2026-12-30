#!/usr/bin/env python3
"""An OpenAI-compatible server for the AI's tests: it answers as vLLM or SGLang does, from
answers the test scripts, and keeps what it was asked.

    ai_mock_server.py [--parent PID]   # prints "PORT <n>", then serves on 127.0.0.1:<n> until
                                       # killed, or till its parent isn't PID (or the one it had)

Control, all JSON:
    POST /mock/config   {"flavor": "vllm"|"sglang", "tool_parser": bool, "json_schema": bool,
                         "reasoning": bool (a reasoning model: echoes think first), "model": str,
                         "max_model_len": int, "chunk": int, "delay": seconds,
                         "pricing": {"prompt": "0.000001", …} (OpenRouter's, in the model card)}
    POST /mock/script   {"answers": [{"content", "reasoning", "tool_calls": [{"name", "arguments"}],
                                      "finish_reason", "prompt_tokens", "completion_tokens"}]}
    POST /mock/fail     {"statuses": [429, 503], "retry_after": "0"}: the next chat requests fail so
    GET  /mock/requests the chat requests so far: {"requests": [{"path", "headers", "body"}]}
    POST /mock/reset
API: GET /v1/models; POST /v1/chat/completions (whole or streamed); POST /tokenize (vLLM's only).
With no answer scripted, it answers "echo: " and the last user message.
"""
import json
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOCK = threading.Lock()


def fresh():
    return {"flavor": "vllm", "tool_parser": True, "json_schema": True, "reasoning": False, "model": "mock-model", "max_model_len": 32768,
            "chunk": 4, "delay": 0.0, "answers": [], "fail": [], "retry_after": "0", "requests": []}


STATE = fresh()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _json(self, status, payload, headers=None):
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        length = int(self.headers.get("Content-Length", "0") or 0)
        raw = self.rfile.read(length) if length else b""
        try:
            return json.loads(raw) if raw else {}
        except ValueError:
            return None

    def do_GET(self):
        if self.path == "/mock/requests":
            with LOCK:
                return self._json(200, {"requests": STATE["requests"]})
        if self.path == "/v1/models":
            with LOCK:
                model, limit, pricing = STATE["model"], STATE["max_model_len"], STATE.get("pricing")
            card = {"id": model, "object": "model", "max_model_len": limit}
            if pricing is not None:
                card["pricing"] = pricing
            return self._json(200, {"object": "list", "data": [card]})
        return self._json(404, {"error": {"message": f"no {self.path} here", "type": "NotFoundError"}})

    def do_POST(self):
        body = self._body()
        if body is None:
            return self._json(400, {"error": {"message": "the body isn't JSON"}})
        if self.path == "/mock/config":
            with LOCK:
                STATE.update(body)
            return self._json(200, {"ok": True})
        if self.path == "/mock/script":
            with LOCK:
                STATE["answers"].extend(body.get("answers", []))
            return self._json(200, {"ok": True})
        if self.path == "/mock/fail":
            with LOCK:
                STATE["fail"].extend(body.get("statuses", []))
                STATE["retry_after"] = str(body.get("retry_after", "0"))
            return self._json(200, {"ok": True})
        if self.path == "/mock/reset":
            with LOCK:
                STATE.clear()
                STATE.update(fresh())
            return self._json(200, {"ok": True})
        if self.path == "/tokenize":
            with LOCK:
                flavor, limit = STATE["flavor"], STATE["max_model_len"]
            if flavor != "vllm":
                return self._json(404, {"detail": "Not Found"})
            text = body.get("prompt") or json.dumps(body.get("messages", ""))
            tokens = list(range(max(1, len(text) // 4)))
            return self._json(200, {"count": len(tokens), "max_model_len": limit, "tokens": tokens})
        if self.path == "/v1/chat/completions":
            return self._chat(body)
        return self._json(404, {"error": {"message": f"no {self.path} here"}})

    def _chat(self, body):
        with LOCK:
            STATE["requests"].append({"path": self.path, "headers": {k.lower(): v for k, v in self.headers.items()}, "body": body})
            failing = STATE["fail"].pop(0) if STATE["fail"] else None
            retry_after = STATE["retry_after"]
            flavor, parser, model = STATE["flavor"], STATE["tool_parser"], STATE["model"]
            schema, thinks = STATE["json_schema"], STATE["reasoning"]
            chunk, delay = max(1, int(STATE["chunk"])), float(STATE["delay"])
        if failing is not None:
            return self._json(failing, {"error": {"message": f"mock failure {failing}", "type": "MockError"}}, {"Retry-After": retry_after})
        if body.get("model") != model:
            return self._json(404, {"error": {"message": f"The model `{body.get('model')}` does not exist.", "type": "NotFoundError"}})
        if body.get("tool_choice") == "auto" and not parser:
            # vLLM's refusal without --enable-auto-tool-choice; SGLang's without a --tool-call-parser.
            return self._json(400, {"error": {"message": '"auto" tool choice requires --enable-auto-tool-choice and --tool-call-parser to be set',
                                              "type": "BadRequestError"}})
        wants_schema = (body.get("response_format") or {}).get("type") == "json_schema"
        if wants_schema and not schema:
            return self._json(400, {"error": {"message": "response_format json_schema isn't supported", "type": "BadRequestError"}})
        with LOCK:
            answer = STATE["answers"].pop(0) if STATE["answers"] else None
        if answer is None:
            last = next((m.get("content") for m in reversed(body.get("messages", [])) if m.get("role") == "user"), "")
            answer = {"content": f"echo: {last}"}
            if wants_schema:
                # What a schema-guided model gives: an object of the schema's first required field.
                field = ((body["response_format"].get("json_schema") or {}).get("schema") or {}).get("required", ["value"])[0]
                answer = {"content": json.dumps({field: 7})}
            elif body.get("tools") and body.get("tool_choice") != "none" and parser:
                answer = {"content": "", "tool_calls": [{"name": body["tools"][0]["function"]["name"], "arguments": json.dumps({"n": 7})}]}
            if thinks:
                answer["reasoning"] = "Thinking about it."
        content = answer.get("content", "")
        reasoning = answer.get("reasoning", "")
        calls = answer.get("tool_calls", []) if parser else []
        if answer.get("tool_calls") and not parser:
            # Without a parser, the model's tool call is only text in its answer.
            content = content + json.dumps({"name": answer["tool_calls"][0]["name"], "arguments": json.loads(answer["tool_calls"][0]["arguments"])})
        finish = answer.get("finish_reason") or ("tool_calls" if calls else "stop")
        usage = {"prompt_tokens": answer.get("prompt_tokens", 10), "completion_tokens": answer.get("completion_tokens", max(1, len(content) // 4)),
                 "total_tokens": 0}
        usage["total_tokens"] = usage["prompt_tokens"] + usage["completion_tokens"]
        if flavor == "vllm":
            usage["prompt_tokens_details"] = {"cached_tokens": answer.get("cached_tokens", 0)}
        if "usage" in answer:  # as scripted, kinds and all: what a server may send of the wrong kind
            usage = answer["usage"]
        created = int(time.time())
        ident = "chatcmpl-mock"
        if not body.get("stream"):
            if delay:
                time.sleep(delay)  # a whole answer takes its time too
            message = {"role": "assistant", "content": content or None}
            if reasoning:
                message["reasoning_content"] = reasoning
            if calls:
                message["tool_calls"] = [{"id": f"call_{i}", "type": "function", "function": {"name": c["name"], "arguments": c["arguments"]}}
                                         for i, c in enumerate(calls)]
            return self._json(200, {"id": ident, "object": "chat.completion", "created": created, "model": model,
                                    "choices": [{"index": 0, "message": message, "finish_reason": finish}], "usage": usage})
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()

        def send(payload):
            data = ("data: " + (payload if isinstance(payload, str) else json.dumps(payload)) + "\n\n").encode()
            self.wfile.write(b"%x\r\n%s\r\n" % (len(data), data))
            self.wfile.flush()
            if delay:
                time.sleep(delay)

        def delta(d, finish_reason=None):
            return {"id": ident, "object": "chat.completion.chunk", "created": created, "model": model,
                    "choices": [{"index": 0, "delta": d, "finish_reason": finish_reason}]}

        try:
            comment = b": keep-alive\n\n"  # a comment, as servers send to keep a stream open
            self.wfile.write(b"%x\r\n%s\r\n" % (len(comment), comment))
            send(delta({"role": "assistant", "content": ""}))
            for i in range(0, len(reasoning), chunk):
                send(delta({"reasoning_content": reasoning[i:i + chunk]}))
            for i in range(0, len(content), chunk):
                send(delta({"content": content[i:i + chunk]}))
            for index, call in enumerate(calls):
                send(delta({"tool_calls": [{"index": index, "id": f"call_{index}", "type": "function", "function": {"name": call["name"], "arguments": ""}}]}))
                arguments = call["arguments"]
                for i in range(0, len(arguments), chunk):
                    send(delta({"tool_calls": [{"index": index, "function": {"arguments": arguments[i:i + chunk]}}]}))
            send(delta({}, finish))
            if (body.get("stream_options") or {}).get("include_usage"):
                send({"id": ident, "object": "chat.completion.chunk", "created": created, "model": model, "choices": [], "usage": usage})
            send("[DONE]")
            self.wfile.write(b"0\r\n\r\n")
            self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError):
            pass  # the client went: a cancel


def watch(parent):
    """Gone with what started it: a test that crashed never stops it, and it would hold the
    test's output open."""
    while os.getppid() == parent:
        time.sleep(0.2)
    os._exit(0)


def main():
    parent = os.getppid()
    if len(sys.argv) == 3 and sys.argv[1] == "--parent":
        parent = int(sys.argv[2])
    threading.Thread(target=watch, args=(parent,), daemon=True).start()
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    print(f"PORT {server.server_address[1]}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
