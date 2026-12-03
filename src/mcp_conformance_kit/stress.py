"""Seeded overlapping echo calls on a monotonic virtual clock."""

from __future__ import annotations

import random
from typing import Protocol, Self

from pydantic import Field, model_validator

from ._core import ConformanceModel, Ledger, SuiteResult
from .transport import Frame


class StressConfig(ConformanceModel):
    seed: int = Field(default=0, strict=True)
    requests: int = Field(default=32, ge=2, le=65536, strict=True)
    max_in_flight: int = Field(default=8, ge=2, le=256, strict=True)

    @model_validator(mode="after")
    def _window(self) -> Self:
        if self.max_in_flight > self.requests:
            raise ValueError("max_in_flight must fit within the request count")
        return self


class LatencyStats(ConformanceModel):
    p50: int
    p95: int
    p99: int
    max: int


class StressReport(SuiteResult):
    config: StressConfig
    delivered: int
    peak_in_flight: int
    backpressure_count: int
    out_of_order: int
    latency_ticks: LatencyStats


class StressServer(Protocol):
    def submit(self, request: Frame, due: int) -> bool: ...
    def notify(self, frame: Frame) -> Frame | None: ...
    def poll(self, now: int) -> list[Frame]: ...


DEFAULT_CONFIG = StressConfig()


def _call(identifier: str | int, text: str) -> Frame:
    return {
        "jsonrpc": "2.0",
        "method": "tools/call",
        "id": identifier,
        "params": {"name": "echo", "arguments": {"text": text}},
    }


def run_stress_suite(
    config: StressConfig = DEFAULT_CONFIG, server: StressServer | None = None
) -> StressReport:
    if server is None:
        from .reference_servers import ReferenceServer

        server = ReferenceServer(config.max_in_flight)
    target = server
    randomizer = random.Random(config.seed)
    log = Ledger()
    identifiers: list[str | int] = [
        i // 2 if i % 2 == 0 else str(i // 2) for i in range(config.requests)
    ]
    expected = {identifier: f"echo-{i}" for i, identifier in enumerate(identifiers)}
    order = {identifier: i for i, identifier in enumerate(identifiers)}
    cancel_id = "cancel-pending"
    seen: set[str | int] = set()
    starts: dict[str | int, int] = {}
    latencies = []
    cursor = now = peak = refused = delivered = inversions = 0
    highest = -1
    unique = correlated = silent = True
    cancel_accepted = False
    cancellation_sent = False

    def observe(replies: list[Frame]) -> None:
        nonlocal delivered, inversions, highest, unique, correlated, silent
        for reply in replies:
            identifier = reply.get("id")
            delivered += 1
            if identifier == cancel_id:
                silent = False
                continue
            if type(identifier) not in (str, int) or identifier not in starts:
                correlated = False
                continue
            if identifier in seen:
                unique = False
                continue
            seen.add(identifier)
            text = expected[identifier]
            correlated &= reply == {
                "jsonrpc": "2.0",
                "id": identifier,
                "result": {
                    "content": [{"type": "text", "text": text}],
                    "structuredContent": {"text": text},
                },
            }
            position = order[identifier]
            inversions += int(position < highest)
            highest = max(highest, position)
            latencies.append(now - starts[identifier])

    try:
        # Admit a cancellable request before the first full wave. Retry the first
        # refused call after cancellation releases its slot.
        cancel_accepted = target.submit(_call(cancel_id, cancel_id), config.max_in_flight + 2)
        while cursor < config.requests:
            width = config.max_in_flight
            delays = list(range(1, width + 1))
            randomizer.shuffle(delays)
            if delays == sorted(delays):
                delays.reverse()
            active = int(cursor == 0 and cancel_accepted)
            before = cursor
            while cursor < config.requests and active <= width:
                identifier = identifiers[cursor]
                due = now + delays[(cursor - before) % width]
                if not target.submit(_call(identifier, expected[identifier]), due):
                    refused += 1
                    if cursor == 0 or active != width:
                        log.check("STRESS-004", "admission", False, "Premature backpressure")
                    if before == 0 and cancel_accepted and active == width:
                        cancel = {
                            "jsonrpc": "2.0",
                            "method": "notifications/cancelled",
                            "params": {"requestId": cancel_id},
                        }
                        silent &= target.notify(cancel) is None
                        cancellation_sent = True
                        active -= 1
                        # Only the initial refusal can cancel this request.
                        cancel_accepted = False
                        continue
                    break
                starts[identifier] = now
                cursor += 1
                active += 1
                peak = max(peak, active)
            if before == 0 and cancel_accepted:
                silent &= (
                    target.notify(
                        {
                            "jsonrpc": "2.0",
                            "method": "notifications/cancelled",
                            "params": {"requestId": cancel_id},
                        }
                    )
                    is None
                )
                cancellation_sent = True
            for _ in range(width + 2):
                now += 1
                observe(target.poll(now))
            if cursor == before or len(seen) != cursor:
                # The drain deadline expired. Preserve unanswered IDs and stop admission.
                break
    except Exception:  # noqa: BLE001 - isolate exceptions from the supplied scheduler.
        log.check("STRESS-006", "scheduler", False, "Server raised during workload")

    log.check("STRESS-001", "delivery", unique, "Duplicate response ID")
    log.check("STRESS-002", "correlation", correlated, "Incorrect typed ID or echo content")
    log.check("STRESS-003", "completion", seen == set(expected), "Missing request completion")
    log.check(
        "STRESS-004",
        "in-flight bound",
        peak == config.max_in_flight and refused > 0,
        "Window or admission bound violated",
    )
    log.check(
        "STRESS-005",
        "pending cancellation",
        silent and cancellation_sent,
        "Cancellation failed to release its slot silently",
    )
    latencies.sort()

    def percentile(p: int) -> int:
        return latencies[(len(latencies) * p + 99) // 100 - 1] if latencies else 0

    return StressReport(
        findings=log.result().findings,
        config=config,
        delivered=delivered,
        peak_in_flight=peak,
        backpressure_count=refused,
        out_of_order=inversions,
        latency_ticks=LatencyStats(
            p50=percentile(50), p95=percentile(95), p99=percentile(99), max=percentile(100)
        ),
    )
