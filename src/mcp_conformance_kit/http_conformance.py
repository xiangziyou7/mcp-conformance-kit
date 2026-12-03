"""Socket-free Streamable HTTP release profile with finite, replayable SSE streams."""

from __future__ import annotations

import json
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from functools import partial
from types import MappingProxyType
from typing import TYPE_CHECKING, Protocol

from ._core import KIT_VERSION, Ledger, SuiteResult, canonical_json, decode_object
from ._rpc import VERSION, has_code
from .transport import Frame

if TYPE_CHECKING:
    from .reference_servers import CompliantReferenceServer

JSON_TYPE = "application/json"
SSE_TYPE = "text/event-stream"
SESSION = "mcp-session-id"
PROTOCOL = "mcp-protocol-version"
HTTP_VERSIONS = {"2025-03-26", VERSION, "2025-11-25"}
DEFAULT_LIMIT = 65536
HTTP_FAULTS = {
    "ignore_content_type": "HTTP-001",
    "ignore_accept": "HTTP-002",
    "ignore_session": "HTTP-003",
    "ignore_version": "HTTP-004",
    "untrusted_origin": "HTTP-005",
    "replay_inclusive": "HTTP-006",
    "notification_body": "HTTP-007",
    "invalid_payload": "HTTP-008",
}


def _headers(values: Mapping[str, str]) -> Mapping[str, str]:
    normalized = {key.lower(): value for key, value in values.items()}
    if len(normalized) != len(values):
        raise ValueError("Ambiguous duplicate HTTP header")
    return MappingProxyType(normalized)


@dataclass(frozen=True, slots=True)
class HttpRequest:
    method: str
    headers: Mapping[str, str] = field(default_factory=dict)
    body: bytes = b""

    def __post_init__(self) -> None:
        object.__setattr__(self, "headers", _headers(self.headers))
        object.__setattr__(self, "body", bytes(self.body))


@dataclass(frozen=True, slots=True)
class HttpResponse:
    status: int
    headers: Mapping[str, str] = field(default_factory=dict)
    body: bytes | tuple[bytes, ...] = b""

    def __post_init__(self) -> None:
        object.__setattr__(self, "headers", _headers(self.headers))
        if not isinstance(self.body, bytes):
            object.__setattr__(self, "body", tuple(bytes(chunk) for chunk in self.body))

    @property
    def chunks(self) -> tuple[bytes, ...]:
        return (self.body,) if isinstance(self.body, bytes) else self.body


@dataclass(frozen=True, slots=True)
class SseEvent:
    id: str
    event: str
    data: str

    def encode(self, newline: str = "\n") -> bytes:
        if newline not in ("\n", "\r\n"):
            raise ValueError("Invalid SSE newline")
        if not self.id or not self.event or any(c in self.id + self.event for c in "\r\n\0"):
            raise ValueError("Invalid SSE field")
        lines = [f"id: {self.id}", f"event: {self.event}"]
        data = self.data.replace("\r\n", "\n").replace("\r", "\n")
        lines.extend("data: " + line for line in data.split("\n"))
        return (newline.join(lines) + newline * 2).encode("utf-8")


def parse_sse(chunks: Iterable[bytes]) -> tuple[SseEvent, ...]:
    """Validate this profile's explicit, blank-line-terminated message frames."""
    events = []
    fields: dict[str, str] = {}
    data: list[str] = []
    pending = bytearray()
    for chunk in chunks:
        pieces = chunk.split(b"\n")
        for piece in pieces[:-1]:
            pending.extend(piece)
            line = pending.removesuffix(b"\r").decode("utf-8")
            pending.clear()
            if "\r" in line:
                raise ValueError("Expected LF or CRLF framing")
            if not line:
                if fields or data:
                    if not (fields.get("id") and fields.get("event") and data):
                        raise ValueError("Incomplete SSE event")
                    events.append(SseEvent(fields["id"], fields["event"], "\n".join(data)))
                fields.clear()
                data.clear()
            elif not line.startswith(":"):
                key, _, value = line.partition(":")
                value = value.removeprefix(" ")
                if key == "data":
                    data.append(value)
                elif key in ("id", "event"):
                    if key in fields or "\0" in value or "\r" in value:
                        raise ValueError("Invalid SSE field")
                    fields[key] = value
        pending.extend(pieces[-1])
    if pending or fields or data:
        raise ValueError("Unterminated SSE frame")
    return tuple(events)


class InMemoryStreamableHttpApp(Protocol):
    def handle(self, request: HttpRequest) -> HttpResponse: ...


def _media(headers: Mapping[str, str]) -> str:
    return headers.get("content-type", "").partition(";")[0].strip().lower()


def _negotiate(accept: str, offered: tuple[str, ...]) -> str | None:
    candidates = []
    for priority, mime in enumerate(offered):
        match = (-1, 0.0)
        for item in accept.lower().split(","):
            media, *params = (part.strip() for part in item.split(";"))
            if media not in (mime, mime.partition("/")[0] + "/*", "*/*"):
                continue
            quality = next((p[2:] for p in params if p.startswith("q=")), "1")
            try:
                q = float(quality)
            except ValueError:
                q = 0.0
            specificity = 2 - media.count("*")
            if specificity > match[0]:
                match = (specificity, q if 0 <= q <= 1 else 0.0)
        if match[1] > 0:
            candidates.append((match[1], -priority, mime))
    return max(candidates)[2] if candidates else None


@dataclass(slots=True)
class _Session:
    rpc: CompliantReferenceServer
    version: str
    streams: dict[str, tuple[SseEvent, ...]] = field(default_factory=dict)


def _stream(events: tuple[SseEvent, ...], headers: Mapping[str, str]) -> HttpResponse:
    raw = b"".join(e.encode("\r\n" if i % 2 else "\n") for i, e in enumerate(events))
    return HttpResponse(
        200,
        {**headers, "content-type": SSE_TYPE},
        tuple(raw[i : i + 7] for i in range(0, len(raw), 7)),
    )


class ReferenceHttpMcpServer:
    def __init__(
        self,
        defect: str | None = None,
        *,
        allowed_origins: Iterable[str] = ("http://localhost", "http://127.0.0.1"),
        max_body_bytes: int = DEFAULT_LIMIT,
    ) -> None:
        if defect is not None and defect not in HTTP_FAULTS:
            raise ValueError("Unknown HTTP fixture defect")
        if max_body_bytes < 1:
            raise ValueError("Expected a positive payload limit")
        self.defect = defect
        self.allowed_origins = frozenset(allowed_origins)
        self.max_body_bytes = max_body_bytes
        self._sessions: dict[str, _Session] = {}
        self._serial = 0

    def _events(self, sid: str, state: _Session, frames: list[Frame]) -> tuple[SseEvent, ...]:
        stream_id = f"{sid}.{len(state.streams) + 1}"
        events = tuple(
            SseEvent(
                f"{stream_id}.{i}",
                "message",
                json.dumps(frame, ensure_ascii=False).encode("utf-8", "backslashreplace").decode(),
            )
            for i, frame in enumerate(frames)
        )
        state.streams[stream_id] = events
        return events

    def handle(self, request: HttpRequest) -> HttpResponse:
        headers = request.headers
        if (
            "origin" in headers
            and headers["origin"] not in self.allowed_origins
            and self.defect != "untrusted_origin"
        ):
            return HttpResponse(403)
        if request.method not in ("GET", "POST", "DELETE"):
            return HttpResponse(405)
        version = headers.get(PROTOCOL)
        if version is not None and version not in HTTP_VERSIONS and self.defect != "ignore_version":
            return HttpResponse(400)
        sid = headers.get(SESSION, "")
        state = self._sessions.get(sid)
        frame: Frame = {}
        if request.method == "POST":
            if _media(headers) != JSON_TYPE and self.defect != "ignore_content_type":
                return HttpResponse(415)
            if len(request.body) > self.max_body_bytes:
                return HttpResponse(200 if self.defect == "invalid_payload" else 413)
            try:
                frame = decode_object(request.body)
            except (ValueError, RecursionError):
                return HttpResponse(200 if self.defect == "invalid_payload" else 400)
        init = frame.get("method") == "initialize" and "id" in frame
        if state is None and (SESSION in headers or not init):
            return HttpResponse(200 if self.defect == "ignore_session" else 404)
        if state is not None and version != state.version and self.defect != "ignore_version":
            return HttpResponse(400)
        if request.method == "DELETE":
            del self._sessions[sid]
            return HttpResponse(204)
        offered = (SSE_TYPE,) if request.method == "GET" else (JSON_TYPE, SSE_TYPE)
        media = _negotiate(headers.get("accept", ""), offered)
        if self.defect == "ignore_accept":
            media = offered[0]
        if media is None:
            return HttpResponse(406)
        if request.method == "GET":
            assert state is not None
            cursor = headers.get("last-event-id")
            if cursor is not None:
                events = state.streams.get(cursor.rpartition(".")[0], ())
                for index, event in enumerate(events):
                    if event.id == cursor:
                        start = index if self.defect == "replay_inclusive" else index + 1
                        return _stream(events[start:], {})
                return HttpResponse(400)
            frames = [
                {
                    "jsonrpc": "2.0",
                    "method": "notifications/message",
                    "params": {"level": "info", "data": f"sample {i} \u00b5"},
                }
                for i in range(3)
            ]
            return _stream(self._events(sid, state, frames), {})
        response_headers = {}
        if init:
            from .reference_servers import CompliantReferenceServer

            if state is not None:
                return HttpResponse(400)
            rpc = CompliantReferenceServer()
            reply = rpc.handle(frame)
            if reply and "result" in reply:
                negotiated = reply["result"]["protocolVersion"]
                if negotiated not in HTTP_VERSIONS:
                    negotiated = reply["result"]["protocolVersion"] = VERSION
                self._serial += 1
                sid = f"session-{self._serial}"
                state = self._sessions[sid] = _Session(rpc, negotiated)
                response_headers[SESSION] = sid
        else:
            assert state is not None
            reply = state.rpc.handle(frame)
        if reply is None:
            return HttpResponse(202, body=b"{}" if self.defect == "notification_body" else b"")
        if media == SSE_TYPE and state is not None:
            return _stream(self._events(sid, state, [reply]), response_headers)
        return HttpResponse(
            200,
            {**response_headers, "content-type": JSON_TYPE},
            canonical_json(reply).encode("ascii"),
        )


ConformanceReport = SuiteResult


def _rpc(method: str, identifier: int | str | None = None) -> Frame:
    frame: Frame = {"jsonrpc": "2.0", "method": method}
    if identifier is not None:
        frame["id"] = identifier
    return frame


def _message(response: HttpResponse) -> Frame:
    if _media(response.headers) == SSE_TYPE:
        events = parse_sse(response.chunks)
        if len(events) != 1 or events[0].event != "message":
            raise ValueError("Expected one SSE message")
        return decode_object(events[0].data.encode("utf-8"))
    if _media(response.headers) != JSON_TYPE:
        raise ValueError("Expected JSON response")
    return decode_object(b"".join(response.chunks))


def run_http_conformance(
    app: InMemoryStreamableHttpApp,
    *,
    allowed_origin: str = "http://localhost",
    max_body_bytes: int = DEFAULT_LIMIT,
) -> ConformanceReport:
    if max_body_bytes < 1:
        raise ValueError("Expected a positive payload limit")
    log = Ledger()
    base = {"content-type": JSON_TYPE, "accept": JSON_TYPE}
    init = _rpc("initialize", 1) | {
        "params": {
            "protocolVersion": VERSION,
            "capabilities": {},
            "clientInfo": {"name": "mcp-conformance-kit", "version": KIT_VERSION},
        }
    }
    ping = _rpc("ping", "ping")
    sessions: dict[str, str] = {}

    def send(headers: Mapping[str, str], frame: Frame, method: str = "POST") -> HttpResponse:
        response = app.handle(
            HttpRequest(
                method, headers, canonical_json(frame).encode("ascii") if method == "POST" else b""
            )
        )
        if (
            method == "POST"
            and frame == init
            and response.status == 200
            and SESSION in response.headers
        ):
            sessions[response.headers[SESSION]] = VERSION
        elif method == "DELETE" and response.status in (200, 204):
            sessions.pop(headers.get(SESSION, ""), None)
        return response

    def check(rule: str, subject: str, probe: Callable[[], bool]) -> None:
        try:
            ok = probe()
        except Exception:  # noqa: BLE001 - isolate exceptions from the supplied adapter.
            ok = False
        log.check(rule, subject, ok, "Unexpected HTTP status, headers, payload or server exception")

    def rejected(response: HttpResponse, statuses: tuple[int, ...]) -> bool:
        if response.status in statuses:
            body = b"".join(response.chunks).lower()
            return not any(detail in body for detail in (b"traceback", b"stack trace", b'file "'))
        message = _message(response)
        return (
            message.get("jsonrpc") == "2.0"
            and "id" in message
            and message["id"] is None
            and "result" not in message
            and has_code(message, -32700)
        )

    def content_type(headers: Mapping[str, str]) -> bool:
        return rejected(send(headers, init), (415,))

    for mime in (None, "text/plain"):
        headers = {"accept": JSON_TYPE}
        if mime is not None:
            headers["content-type"] = mime
        check("HTTP-001", "Content-Type " + str(mime), partial(content_type, headers))

    def initialize(*, notify: bool = True) -> dict[str, str]:
        response = send(base, init)
        reply = _message(response)
        sid = response.headers.get(SESSION, "")
        if not (
            response.status == 200
            and type(reply.get("id")) is int
            and reply.get("id") == 1
            and reply.get("jsonrpc") == "2.0"
            and sid
            and all(33 <= ord(c) <= 126 for c in sid)
        ):
            raise ValueError("Invalid initialize response")
        version = reply["result"]["protocolVersion"]
        if version not in HTTP_VERSIONS:
            raise ValueError("Invalid negotiated version")
        sessions[sid] = version
        headers = {**base, SESSION: sid, PROTOCOL: version}
        if notify:
            send(headers, _rpc("notifications/initialized"))
        return headers

    def negotiation() -> bool:
        session = initialize()
        for mime in (JSON_TYPE, SSE_TYPE):
            response = send({**session, "accept": mime}, ping)
            if not (
                response.status == 200
                and _media(response.headers) == mime
                and _message(response) == {"jsonrpc": "2.0", "id": "ping", "result": {}}
            ):
                return False
        return send({**session, "accept": "image/png"}, ping).status == 406

    check("HTTP-002", "POST representation", negotiation)

    def lifecycle() -> bool:
        session = initialize()
        other = initialize()
        if other[SESSION] == session[SESSION]:
            return False
        missing = {k: v for k, v in session.items() if k != SESSION}
        unknown = {**session, SESSION: "unknown-session"}
        return (
            all(send(h, ping).status in (400, 404) for h in (missing, unknown))
            and send(session, ping, "DELETE").status in (200, 204)
            and send(session, ping).status in (400, 404)
            and send(other, ping).status == 200
        )

    check("HTTP-003", "issue, echo, terminate and isolate sessions", lifecycle)

    def versions() -> bool:
        session = initialize()
        return (
            all(
                send({**session, PROTOCOL: v}, ping).status == 400
                for v in ("invalid", "2099-01-01")
            )
            and send(session, ping).status == 200
        )

    check("HTTP-004", "negotiated version", versions)

    def origins() -> bool:
        session = initialize()
        untrusted = {"origin": "https://untrusted.invalid"}
        return (
            send({**base, **untrusted}, init).status == 403
            and all(
                send({**session, **untrusted}, ping, method).status == 403
                for method in ("POST", "GET", "DELETE")
            )
            and send({**session, "origin": allowed_origin}, ping).status == 200
        )

    check("HTTP-005", "Origin allowlist", origins)

    def resume() -> bool:
        session = {**initialize(), "accept": SSE_TYPE}

        def read(headers: dict[str, str]) -> tuple[SseEvent, ...]:
            response = send(headers, {}, "GET")
            if response.status != 200 or _media(response.headers) != SSE_TYPE:
                raise ValueError("Expected event stream")
            return parse_sse(response.chunks)

        events = read(session)
        if len(events) < 3 or len({e.id for e in events}) != len(events):
            return False
        for e in events:
            frame = decode_object(e.data.encode("utf-8"))
            if e.event != "message" or frame.get("jsonrpc") != "2.0":
                return False
        # Open another stream before reconnecting to the first.
        if {e.id for e in read(session)}.intersection(e.id for e in events):
            return False
        return all(
            read({**session, "last-event-id": e.id}) == events[i + 1 :]
            for i, e in enumerate(events)
        )

    check("HTTP-006", "SSE framing and exclusive cursor replay", resume)

    def notification() -> bool:
        headers = initialize(notify=False)
        for frame in (
            _rpc("notifications/initialized"),
            _rpc("notifications/cancelled") | {"params": {"requestId": "finished"}},
        ):
            response = send(headers, frame)
            if response.status != 202 or any(response.chunks):
                return False
        return True

    check("HTTP-007", "notification silence", notification)

    def payloads() -> bool:
        session = initialize()
        oversized = canonical_json(ping).encode("ascii") + b" " * max_body_bytes
        return (
            rejected(app.handle(HttpRequest("POST", session, b"{")), (400,))
            and rejected(app.handle(HttpRequest("POST", session, oversized)), (400, 413))
            and send(session, ping).status == 200
        )

    check("HTTP-008", "invalid and oversized payloads", payloads)

    def terminate(sid: str, version: str) -> bool:
        return send({**base, SESSION: sid, PROTOCOL: version}, {}, "DELETE").status in (200, 204)

    for sid, version in tuple(sessions.items()):
        check("HTTP-003", "close probe session", partial(terminate, sid, version))
    return log.result()
