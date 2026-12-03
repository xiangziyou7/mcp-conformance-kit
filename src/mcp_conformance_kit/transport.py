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

from ._core import canonical_json, decode_object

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

    def send(self, frame: Frame) -> Frame | None:
        if self._closed:
            raise TransportError("Transport closed")
        row = next(self._records, None)
        if row is None or canonical_json(row[0]) != canonical_json(frame):
            self.close()
            raise TransportError("Request does not match the next transcript record")
        return row[1]

    def assert_exhausted(self) -> None:
        if next(self._records, None) is not None:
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

    def send(self, frame: Frame) -> Frame | None:
        if self._closed:
            raise TransportError("Transport closed")
        data = canonical_json(frame).encode("ascii") + b"\n"
        if len(data) > self.max_frame_bytes:
            raise TransportError("Request exceeds frame byte limit")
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
            writer.join(self.timeout)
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
