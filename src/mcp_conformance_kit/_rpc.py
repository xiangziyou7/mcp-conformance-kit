"""Shared wire assertions for live and recorded exchanges."""

from __future__ import annotations

from typing import Any

from ._core import Ledger
from .transport import Frame, McpTransport

VERSION = "2025-06-18"
VERSIONS = {"2024-11-05", "2025-03-26", VERSION, "2025-11-25"}


def valid_request(request: Frame) -> bool:
    return (
        request.get("jsonrpc") == "2.0"
        and isinstance(request.get("method"), str)
        and ("id" not in request or type(request["id"]) in (int, str))
    )


def envelope(log: Ledger, request: Frame, response: Frame | None, subject: str) -> bool:
    if "id" not in request and valid_request(request):
        return log.check(
            "rpc.notification", subject, response is None, "Notification received a response"
        )
    if not log.check(
        "rpc.response", subject, isinstance(response, dict), "Missing response object"
    ):
        return False
    assert response is not None
    valid = log.check(
        "rpc.version", subject, response.get("jsonrpc") == "2.0", "Expected JSON-RPC 2.0"
    )
    expected = request.get("id")
    actual = response.get("id")
    # An invalid request may have an unidentifiable id (JSON-RPC section 5).
    invalid_request = (
        isinstance(response.get("error"), dict) and response["error"].get("code") == -32600
    )
    same_id = (type(expected) is type(actual) and expected == actual) or (
        invalid_request and not valid_request(request) and actual is None
    )
    valid &= log.check("rpc.id", subject, "id" in response and same_id, "Incorrect response ID")
    valid &= log.check(
        "rpc.exclusive",
        subject,
        ("result" in response) != ("error" in response),
        "Expected exactly one of result and error",
    )
    if "error" in response:
        error = response["error"]
        valid &= log.check(
            "rpc.error",
            subject,
            isinstance(error, dict)
            and type(error.get("code")) is int
            and isinstance(error.get("message"), str),
            "Expected an integer code and string message",
        )
    return valid


def has_code(response: Frame | None, code: int) -> bool:
    return (
        response is not None
        and isinstance(response.get("error"), dict)
        and type(response["error"].get("code")) is int
        and response["error"]["code"] == code
    )


class Session:
    def __init__(self, transport: McpTransport, log: Ledger):
        self.transport = transport
        self.log = log
        self.serial = 0

    def exchange(self, frame: Frame, subject: str) -> Frame | None:
        try:
            response = self.transport.send(frame)
        except Exception as exc:  # noqa: BLE001 - report exceptions from arbitrary test handlers.
            self.log.check("rpc.exchange", subject, False, f"Exchange raised {type(exc).__name__}")
            return None
        if envelope(self.log, frame, response, subject):
            return response
        return None

    def call(self, method: str, subject: str, params: Any = None) -> Frame | None:
        self.serial += 1
        frame: Frame = {"jsonrpc": "2.0", "id": self.serial, "method": method}
        if params is not None:
            frame["params"] = params
        return self.exchange(frame, subject)
