"""Synchronous JSON-RPC transports. Each instance owns one serial session."""

from __future__ import annotations

import math
import os
import shutil
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Generator, Sequence
from pathlib import Path
from queue import Empty, Full, Queue
from typing import Any, Protocol, Self

from ._core import KIT_VERSION, canonical_json, decode_object

Frame = dict[str, Any]
Handler = Callable[[Frame], Frame | None]
DEFAULT_CAP = 1 << 20


class TransportError(ValueError):
    """An exchange could not be completed within the transport contract."""


class McpTransport(Protocol):
    def send(self, frame: Frame) -> Frame | None: ...
    def close(self) -> None: ...


class InMemoryServerTransport:
    def __init__(self, handler: Handler):
        self._handler = handler
        self._closed = False

    def send(self, frame: Frame) -> Frame | None:
        if self._closed:
            raise TransportError("Transport closed")
        reply = self._handler(decode_object(canonical_json(frame).encode("ascii")))
        return None if reply is None else decode_object(canonical_json(reply).encode("ascii"))

    def close(self) -> None:
        self._closed = True


def transcript_records(
    path: Path, cap: int = DEFAULT_CAP
) -> Generator[tuple[Frame, Frame | None], None, None]:
    if cap < 1:
        raise ValueError("Expected a positive record limit")
    with path.open("rb") as stream:
        while line := stream.readline(cap + 1):
            if len(line) > cap:
                raise TransportError("Transcript record exceeds byte limit")
            row = decode_object(line)
            if set(row) != {"request", "response"} or not isinstance(row["request"], dict):
                raise TransportError("Expected request and response fields")
            if row["response"] is not None and not isinstance(row["response"], dict):
                raise TransportError("Expected an object or null response")
            yield row["request"], row["response"]


class TranscriptReplayTransport:
    def __init__(self, path: str | Path, *, max_record_bytes: int = DEFAULT_CAP):
        self._records = transcript_records(Path(path), max_record_bytes)
        self._closed = False
        self._next: tuple[Frame, Frame | None] | None = None

    def _client_version(self) -> str:
        if self._next is None:
            try:
                self._next = next(self._records, None)
            except (OSError, ValueError, RecursionError):
                # Let the normal exchange path report an unreadable transcript.
                self.close()
                return KIT_VERSION
        if self._next is None or self._next[0].get("method") != "initialize":
            return KIT_VERSION
        params = self._next[0].get("params")
        info = params.get("clientInfo") if isinstance(params, dict) else None
        for version in ("0.1.0", "0.2.0", "1.0.0", "1.1.0", "1.2.0"):
            if info == {"name": "mcp-conformance-kit", "version": version}:
                return version
        return KIT_VERSION

    def send(self, frame: Frame) -> Frame | None:
        if self._closed:
            raise TransportError("Transport closed")
        row = self._next or next(self._records, None)
        self._next = None
        if row is None or canonical_json(row[0]) != canonical_json(frame):
            self.close()
            raise TransportError("Request does not match the next transcript record")
        return row[1]

    def assert_exhausted(self) -> None:
        if self._next is not None or next(self._records, None) is not None:
            self.close()
            raise TransportError("Unconsumed transcript records")

    def close(self) -> None:
        self._closed = True
        self._records.close()


class StdioSubprocessTransport:
    """Bounded UTF-8 NDJSON over pipes. Deadlines cover both write and read."""

    def __init__(
        self,
        command: Sequence[str],
        *,
        timeout: float = 5.0,
        max_frame_bytes: int = DEFAULT_CAP,
        notification_wait: float = 0.05,
    ):
        if not command or isinstance(command, str):
            raise ValueError("Expected a command argument vector")
        if not math.isfinite(timeout) or timeout <= 0 or max_frame_bytes < 1:
            raise ValueError("Expected a positive deadline and byte cap")
        if not math.isfinite(notification_wait) or not 0 < notification_wait <= timeout:
            raise ValueError("Notification observation window must fit within the deadline")
        self.timeout = timeout
        self.max_frame_bytes = max_frame_bytes
        self.notification_wait = notification_wait
        self._closed = False
        self._stop = threading.Event()
        self._incoming: Queue[Frame | TransportError] = Queue(2)
        argv = list(command)
        if sys.platform == "win32":
            program = shutil.which(argv[0])
            if program is None:
                raise FileNotFoundError(f"Executable not found: {argv[0]}")
            argv[0] = program
            argv = [
                sys.executable,
                "-I",
                "-S",
                str(Path(__file__).with_name("_windows_host.py")),
                *argv,
            ]
        self._process = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            start_new_session=os.name == "posix",
        )
        assert self._process.stdin is not None and self._process.stdout is not None
        self._stdin = self._process.stdin
        self._stdout = self._process.stdout
        self._reader = threading.Thread(target=self._read, daemon=True)
        self._reader.start()

    def _read(self) -> None:
        while not self._stop.is_set():
            item: Frame | TransportError
            try:
                line = self._stdout.readline(self.max_frame_bytes + 1)
                if not line or len(line) > self.max_frame_bytes or not line.endswith(b"\n"):
                    raise TransportError("Incomplete or oversized response frame")
                item = decode_object(line)
                if (
                    item.get("jsonrpc") == "2.0"
                    and isinstance(item.get("method"), str)
                    and item["method"].startswith("notifications/")
                    and "id" not in item
                    and "error" not in item
                    and "result" not in item
                ):
                    continue
            except (ValueError, OSError, RecursionError):
                item = TransportError("Invalid or incomplete response frame")
            while not self._stop.is_set():
                try:
                    self._incoming.put(item, timeout=0.05)
                    break
                except Full:
                    continue
            if isinstance(item, TransportError):
                return

    def _write(self, *frames: Frame) -> float:
        if self._closed:
            raise TransportError("Transport closed")
        lines = [canonical_json(frame).encode("ascii") + b"\n" for frame in frames]
        if any(len(line) > self.max_frame_bytes for line in lines):
            raise TransportError("Request exceeds frame byte limit")
        data = b"".join(lines)
        deadline = time.monotonic() + self.timeout
        failed = threading.Event()

        def write() -> None:
            try:
                self._stdin.write(data)
                self._stdin.flush()
            except (ValueError, OSError):
                failed.set()

        writer = threading.Thread(target=write, daemon=True)
        writer.start()
        try:
            writer.join(max(0, deadline - time.monotonic()))
            if writer.is_alive() or failed.is_set():
                raise TransportError("Request write failed or expired")
        except BaseException:
            self.close()
            writer.join(self.timeout)
            raise
        return deadline

    def cancel_pending(self, request: Frame, cancel: Frame, fence: Frame) -> list[Frame]:
        """Send cancellation before reading the target's reply, then observe a ping barrier."""
        deadline = self._write(request, cancel, fence)
        replies: list[Frame] = []
        observed_fence = False
        try:
            while len(replies) < 4:
                remaining = deadline - time.monotonic()
                try:
                    wait = min(self.notification_wait, remaining) if observed_fence else remaining
                    item = self._incoming.get(timeout=max(0, wait))
                except Empty:
                    if observed_fence and remaining >= self.notification_wait:
                        break
                    raise TransportError("Cancellation probe deadline expired") from None
                if isinstance(item, TransportError):
                    raise item
                replies.append(item)
                observed_fence |= item.get("id") == fence["id"]
            return replies
        except BaseException:
            self.close()
            raise

    def send(self, frame: Frame) -> Frame | None:
        deadline = self._write(frame)
        try:
            remaining = max(0, deadline - time.monotonic())
            notification = (
                "id" not in frame
                and frame.get("jsonrpc") == "2.0"
                and isinstance(frame.get("method"), str)
            )
            try:
                reply = self._incoming.get(
                    timeout=min(remaining, self.notification_wait) if notification else remaining
                )
            except Empty:
                if notification and remaining >= self.notification_wait:
                    return None
                raise TransportError("Response deadline expired") from None
            if isinstance(reply, TransportError):
                raise reply
            return reply
        except BaseException:
            self.close()
            raise

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._stop.set()
        if sys.platform != "win32":
            try:
                os.killpg(self._process.pid, signal.SIGTERM)
                try:
                    self._process.wait(timeout=1)
                finally:
                    os.killpg(self._process.pid, signal.SIGKILL)
            except (ProcessLookupError, subprocess.TimeoutExpired):
                pass
        elif self._process.poll() is None:
            self._process.terminate()
            try:
                self._process.wait(timeout=1)
            except subprocess.TimeoutExpired:
                self._process.kill()
        self._process.wait()
        self._stdin.close()
        self._reader.join(timeout=1)
        self._stdout.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
