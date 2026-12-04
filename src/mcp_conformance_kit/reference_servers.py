"""Local fixtures for the synchronous MCP profile. Run this module for stdio."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from typing import Any

from ._core import KIT_VERSION, JsonValueError, canonical_json, decode_object
from ._rpc import VERSION, VERSIONS
from .transport import DEFAULT_CAP, Frame

STDIO_FAULTS = {
    "notification-response": "rpc.notification",
    "stringified-id": "rpc.id",
    "result-and-error": "rpc.exclusive",
    "cursor-loop": "list.cycle",
    "duplicate-tool": "list.unique",
    "missing-required": "tool.outcome",
    "malformed-content": "tool.content",
    "unknown-method": "rpc.response",
    "unstable-order": "list.determinism",
    "version-crash": "rpc.exchange",
    "malformed-resource": "resource.contents",
    "unknown-resource": "resource.unknown",
    "missing-prompt-argument": "prompt.required",
    "invalid-prompt-role": "prompt.messages",
    "cancel-response": "cancel.silence",
}
STDIO_DEFECTS = tuple(STDIO_FAULTS)
DEFECTS = STDIO_DEFECTS


def _object(properties: Frame) -> Frame:
    return {
        "type": "object",
        "properties": properties,
        "required": list(properties),
        "additionalProperties": False,
    }


def _tools() -> list[Frame]:
    text = {"type": "string", "minLength": 1, "maxLength": 64}
    return [
        {
            "name": "echo",
            "description": "Return the supplied text.",
            "inputSchema": _object({"text": text}),
            "outputSchema": _object({"text": text}),
        },
        {
            "name": "count",
            "description": "Format an integer between one and eight.",
            "inputSchema": _object({"n": {"type": "integer", "minimum": 1, "maximum": 8}}),
        },
        {
            "name": "color",
            "description": "Return the selected color.",
            "inputSchema": _object({"value": {"$ref": "#/$defs/color"}})
            | {"$defs": {"color": {"type": "string", "enum": ["red", "blue"]}}},
        },
    ]


def _error(identifier: Any, code: int, message: str) -> Frame:
    return {"jsonrpc": "2.0", "id": identifier, "error": {"code": code, "message": message}}


class CompliantReferenceServer:
    def __init__(self, *, version: str = KIT_VERSION) -> None:
        self.version = version
        self.initialized = False
        self.ready = False
        self.collections: dict[str, list[Frame]] = {
            "tools": _tools(),
            "prompts": [
                {"name": "intro"},
                {"name": "summary", "arguments": [{"name": "topic", "required": True}]},
            ],
            "resources": [{"uri": "demo:///a", "name": "A"}, {"uri": "demo:///b", "name": "B"}],
        }

    def handle(self, request: Frame) -> Frame | None:
        identifier = request.get("id")
        method = request.get("method")
        if (
            request.get("jsonrpc") != "2.0"
            or not isinstance(method, str)
            or ("id" in request and type(identifier) not in (str, int))
        ):
            return _error(None, -32600, "Invalid request")
        if "id" not in request:
            if method == "notifications/initialized" and self.initialized:
                self.ready = True
            return None
        params = request.get("params", {})
        if not isinstance(params, dict):
            return _error(identifier, -32602, "Expected named parameters")
        result: Frame
        if method == "initialize":
            proposed = params.get("protocolVersion")
            client = params.get("clientInfo")
            if (
                not isinstance(proposed, str)
                or not isinstance(params.get("capabilities"), dict)
                or not isinstance(client, dict)
                or not all(isinstance(client.get(k), str) for k in ("name", "version"))
            ):
                return _error(identifier, -32602, "Invalid initialization parameters")
            self.initialized = True
            result = {
                "protocolVersion": proposed if proposed in VERSIONS else VERSION,
                "serverInfo": {"name": "reference", "version": self.version},
                "capabilities": {k: {} for k in self.collections},
            }
        elif method == "ping":
            result = {}
        elif not self.ready:
            return _error(identifier, -32002, "Server not initialized")
        elif method == "resources/read":
            uri = params.get("uri")
            if uri not in [item["uri"] for item in self.collections.get("resources", [])]:
                return _error(identifier, -32002, "Resource not found")
            payload = {"blob": "Yg=="} if uri == "demo:///b" else {"text": "A"}
            result = {"contents": [{"uri": uri, **payload}]}
        elif method == "resources/templates/list":
            if "cursor" in params:
                return _error(identifier, -32602, "Invalid cursor")
            result = {"resourceTemplates": [{"name": "Entry", "uriTemplate": "demo:///{entry}"}]}
        elif method == "prompts/get":
            prompt = next(
                (p for p in self.collections.get("prompts", []) if p["name"] == params.get("name")),
                None,
            )
            args = params.get("arguments", {})
            if (
                prompt is None
                or not isinstance(args, dict)
                or any(
                    a.get("required") and not isinstance(args.get(a["name"]), str)
                    for a in prompt.get("arguments", [])
                )
            ):
                return _error(identifier, -32602, "Unknown prompt or missing argument")
            result = {
                "messages": [
                    {
                        "role": "user",
                        "content": {"type": "text", "text": args.get("topic", "Introduction")},
                    }
                ]
            }
        elif method.endswith("/list") and method[:-5] in self.collections:
            key = method[:-5]
            entries = self.collections[key]
            cursors = {f"{key}/{i}": i for i in range(1, len(entries))}
            token = params.get("cursor")
            if "cursor" in params and (not isinstance(token, str) or token not in cursors):
                return _error(identifier, -32602, "Invalid cursor")
            index = cursors[token] if token is not None else 0
            result = {key: entries[index : index + 1]}
            if index + 1 < len(entries):
                result["nextCursor"] = f"{key}/{index + 1}"
        elif method == "tools/call":
            name = params.get("name")
            args = params.get("arguments", {})
            if not isinstance(args, dict):
                return _error(identifier, -32602, "Invalid arguments")
            if (
                name == "echo"
                and set(args) == {"text"}
                and isinstance(args["text"], str)
                and 1 <= len(args["text"]) <= 64
            ):
                result = {
                    "content": [{"type": "text", "text": args["text"]}],
                    "structuredContent": args,
                }
            elif (
                name == "count"
                and set(args) == {"n"}
                and type(args["n"]) in (int, float)
                and args["n"] in range(1, 9)
            ):
                result = {"content": [{"type": "text", "text": str(int(args["n"]))}]}
            elif name == "color" and set(args) == {"value"} and args["value"] in ("red", "blue"):
                result = {"content": [{"type": "text", "text": args["value"]}]}
            else:
                return _error(identifier, -32602, "Unknown tool or invalid arguments")
        else:
            return _error(identifier, -32601, "Method not found")
        return {"jsonrpc": "2.0", "id": identifier, "result": result}

    def __call__(self, request: Frame) -> Frame | None:
        return self.handle(request)


class FaultyReferenceServer(CompliantReferenceServer):
    def __init__(self, defect: str):
        super().__init__()
        if defect not in STDIO_DEFECTS:
            raise ValueError("Unknown fixture defect")
        self.defect = defect
        self._list_runs = 0
        if defect == "duplicate-tool":
            self.collections["tools"][1]["name"] = "echo"

    def handle(self, request: Frame) -> Frame | None:
        method, params = request.get("method"), request.get("params", {})
        if self.defect == "version-crash" and request.get("jsonrpc") != "2.0":
            raise ValueError("Unsupported version")
        if (
            self.defect == "unstable-order"
            and method == "tools/list"
            and isinstance(params, dict)
            and "cursor" not in params
        ):
            self._list_runs += 1
            if self._list_runs > 1:
                self.collections["tools"].reverse()
        reply = super().handle(request)
        if reply is None:
            if self.defect == "notification-response" or (
                self.defect == "cancel-response" and method == "notifications/cancelled"
            ):
                return {"jsonrpc": "2.0", "id": None, "result": {}}
            return None
        if self.defect == "stringified-id" and type(reply["id"]) is int:
            reply["id"] = str(reply["id"])
        elif self.defect == "result-and-error" and "result" in reply:
            reply["error"] = {"code": -32603, "message": "Internal error"}
        elif self.defect == "cursor-loop" and method == "tools/list" and "result" in reply:
            reply["result"]["nextCursor"] = "tools/1"
        elif self.defect == "unknown-method" and reply.get("error", {}).get("code") == -32601:
            return None
        elif (
            self.defect == "missing-required"
            and self.ready
            and method == "tools/call"
            and isinstance(params, dict)
        ):
            if params.get("name") == "echo" and params.get("arguments") == {}:
                return {"jsonrpc": "2.0", "id": reply["id"], "result": {"content": []}}
        elif self.defect == "malformed-content" and method == "tools/call" and "result" in reply:
            reply["result"]["content"] = [{"type": "text"}]
        elif (
            self.defect == "malformed-resource" and method == "resources/read" and "result" in reply
        ):
            reply["result"]["contents"][0].update(text=1, blob="?")
        elif self.defect == "unknown-resource" and method == "resources/read" and "error" in reply:
            return {"jsonrpc": "2.0", "id": reply["id"], "result": {"contents": []}}
        elif (
            self.defect == "missing-prompt-argument"
            and method == "prompts/get"
            and "error" in reply
        ):
            return {"jsonrpc": "2.0", "id": reply["id"], "result": {"messages": []}}
        elif self.defect == "invalid-prompt-role" and method == "prompts/get" and "result" in reply:
            reply["result"]["messages"][0]["role"] = "server"
        return reply


STRESS_FAULTS = {
    "duplicate_response_id": "STRESS-001",
    "swapped_response_id": "STRESS-002",
    "dropped_response": "STRESS-003",
    "unbounded_buffer_overflow": "STRESS-004",
}


FAULT_MATRIX = {**STDIO_FAULTS, "replay_inclusive": "HTTP-006", **STRESS_FAULTS}


class ReferenceServer(CompliantReferenceServer):
    """An initialized echo session with a bounded virtual-time completion queue."""

    def __init__(self, max_in_flight: int = 8, defect: str | None = None) -> None:
        super().__init__()
        if max_in_flight < 1 or (defect is not None and defect not in STRESS_FAULTS):
            raise ValueError("Invalid stress fixture configuration")
        self.initialized = self.ready = True
        self.capacity = max_in_flight
        self.defect = defect
        self._injected = False
        self._queue: list[tuple[int, Frame]] = []

    def submit(self, request: Frame, due: int) -> bool:
        if len(self._queue) >= self.capacity and self.defect != "unbounded_buffer_overflow":
            return False
        reply = self.handle(request)
        if reply is None:
            raise ValueError("Expected an identified request")
        self._queue.append((due, reply))
        return True

    def notify(self, frame: Frame) -> Frame | None:
        if frame.get("method") == "notifications/cancelled":
            target = frame["params"]["requestId"]
            self._queue = [(due, r) for due, r in self._queue if r["id"] != target]
        return self.handle(frame)

    def poll(self, now: int) -> list[Frame]:
        replies = []
        self._queue.sort(key=lambda item: item[0])
        while self._queue and self._queue[0][0] <= now:
            _, reply = self._queue.pop(0)
            if not self._injected:
                if self.defect == "duplicate_response_id":
                    replies.append(reply.copy())
                    self._injected = True
                elif self.defect == "swapped_response_id" and self._queue:
                    other = self._queue[0][1]
                    reply["id"], other["id"] = other["id"], reply["id"]
                    self._injected = True
                elif self.defect == "dropped_response":
                    self._injected = True
                    continue
            replies.append(reply)
        return replies


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--defect", choices=STDIO_DEFECTS)
    args = parser.parse_args(argv)
    server = FaultyReferenceServer(args.defect) if args.defect else CompliantReferenceServer()
    while line := sys.stdin.buffer.readline(DEFAULT_CAP + 1):
        if len(line) > DEFAULT_CAP or not line.endswith(b"\n"):
            return 2
        try:
            request = decode_object(line)
        except JsonValueError:
            reply: Frame | None = _error(None, -32600, "Invalid request")
        except (ValueError, RecursionError):
            reply = _error(None, -32700, "Parse error")
        else:
            reply = server.handle(request)
            params = request.get("params")
            meta = params.get("_meta") if isinstance(params, dict) else None
            if isinstance(meta, dict) and "progressToken" in meta and "id" in request:
                progress = {
                    "jsonrpc": "2.0",
                    "method": "notifications/progress",
                    "params": {"progressToken": meta["progressToken"], "progress": 1},
                }
                sys.stdout.buffer.write(canonical_json(progress).encode("ascii") + b"\n")
        if reply is not None:
            sys.stdout.buffer.write(canonical_json(reply).encode("ascii") + b"\n")
            sys.stdout.buffer.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
