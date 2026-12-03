"""Local fixtures for the synchronous MCP profile. Run this module for stdio."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from typing import Any

from ._core import JsonValueError, canonical_json, decode_object
from ._rpc import VERSION, VERSIONS
from .transport import DEFAULT_CAP, Frame

DEFECTS = (
    "notification-response",
    "stringified-id",
    "result-and-error",
    "cursor-loop",
    "duplicate-tool",
    "missing-required",
    "malformed-content",
    "unknown-method",
    "unstable-order",
    "version-crash",
)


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
    def __init__(self) -> None:
        self.initialized = False
        self.ready = False
        self.collections: dict[str, list[Frame]] = {
            "tools": _tools(),
            "prompts": [{"name": "intro"}, {"name": "summary"}],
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
                "serverInfo": {"name": "reference", "version": "0.1.0"},
                "capabilities": {k: {} for k in self.collections},
            }
        elif method == "ping":
            result = {}
        elif not self.ready:
            return _error(identifier, -32002, "Server not initialized")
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
        if defect not in DEFECTS:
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
            if self.defect == "notification-response":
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
        return reply


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--defect", choices=DEFECTS)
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
        if reply is not None:
            sys.stdout.buffer.write(canonical_json(reply).encode("ascii") + b"\n")
            sys.stdout.buffer.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
