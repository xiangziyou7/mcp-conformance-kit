"""Offline conformance checks for ordered MCP task and progress observations."""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Annotated, Any, Literal

from pydantic import Field, StrictInt, StringConstraints

from ._core import ConformanceModel, Ledger, SuiteResult, sha256_canonical
from .transport import Frame

__all__ = [
    "TASK_FAULTS",
    "TaskRuleCode",
    "TaskState",
    "TaskTraceEvent",
    "TasksConformanceReport",
    "TasksTrace",
    "check_tasks_conformance",
    "reference_tasks_trace",
    "verify_tasks_conformance_report",
]

TaskRuleCode = Literal[
    "TASK-001",
    "TASK-002",
    "TASK-003",
    "TASK-004",
    "TASK-005",
    "TASK-006",
    "TASK-007",
    "TASK-008",
    "TASK-009",
    "TASK-010",
]
TASK_FAULTS: tuple[TaskRuleCode, ...] = (
    "TASK-001",
    "TASK-002",
    "TASK-003",
    "TASK-004",
    "TASK-005",
    "TASK-006",
    "TASK-007",
    "TASK-008",
    "TASK-009",
    "TASK-010",
)
TaskState = Literal["working", "input_required", "completed", "failed", "cancelled"]
_Direction = Literal["client_to_server", "server_to_client"]
_Count = Annotated[StrictInt, Field(ge=0)]
_ACTIVE = ("working", "input_required")
_TERMINAL = ("completed", "failed", "cancelled")
_STATES = (*_ACTIVE, *_TERMINAL)
_CREATE = ("tasks/create", "tools/call")
_PROBLEMS: dict[TaskRuleCode, str] = {
    "TASK-001": "Invalid RPC envelope, request correlation or task creation fields",
    "TASK-002": "Invalid task state or transition from a terminal state",
    "TASK-003": "Invalid progress token, value, total or ordering",
    "TASK-004": "Notification followed task termination or the final response",
    "TASK-005": "Invalid cancellation target or missing cancellation acknowledgement",
    "TASK-006": "Successful outcome followed cancellation",
    "TASK-007": "Lookup did not fail closed or returned a premature result",
    "TASK-008": "Invalid task listing, inconsistent status or duplicate in pagination chain",
    "TASK-009": "Task activity exceeded its TTL",
    "TASK-010": "Invalid progress token declaration or token already in use",
}


class TaskTraceEvent(ConformanceModel):
    direction: _Direction
    timestamp_ms: _Count
    message: Frame


class TasksTrace(ConformanceModel):
    """Wire observations in capture order with a logical clock in milliseconds."""

    server_name: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]
    protocol_version: str = "2025-11-25"
    events: tuple[TaskTraceEvent, ...]


class TasksConformanceReport(ConformanceModel):
    """One finding per rule, with the index of its first violating event."""

    server_name: str
    protocol_version: str
    suite: SuiteResult
    passed: bool
    failed_rules: tuple[TaskRuleCode, ...]
    observed_task_count: _Count
    observed_progress_events: _Count
    report_sha256: Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]


def _object(value: Any) -> Frame:
    return value if isinstance(value, dict) else {}


def _label(value: Any) -> str | None:
    return value if isinstance(value, str) and value.strip() else None


def _identifier(value: Any) -> str | int | None:
    return value if type(value) is int else _label(value)


def _rpc_id(value: Any) -> str | int | None:
    return value if type(value) is int or isinstance(value, str) else None


def _number(value: Any) -> int | float | None:
    # Python compares int and float by numeric value, including integers beyond float precision.
    if type(value) is int or (type(value) is float and math.isfinite(value)):
        return value
    return None


def _task_fields(payload: Frame) -> Frame:
    return _object(payload["task"]) if "task" in payload else payload


@dataclass
class _Task:
    status: str
    created_ms: int | None = None
    ttl_ms: int | None = None
    cancellation_requested: bool = False
    final_result: bool = False

    @property
    def closed(self) -> bool:
        return self.final_result or self.status in _TERMINAL

    def expired(self, now: int) -> bool:
        return (
            self.created_ms is not None
            and self.ttl_ms is not None
            and now > self.created_ms + self.ttl_ms
        )


@dataclass
class _Request:
    method: str
    params: Frame
    task: _Task | None
    replied: bool = False
    cancelled: bool = False
    progress: int | float | None = None

    @property
    def active(self) -> bool:
        if self.cancelled:
            return False
        # A creation acknowledgement transfers the token to the background task.
        return not self.replied or (
            self.method in _CREATE and self.task is not None and not self.task.closed
        )


@dataclass
class _Listing:
    tasks: set[str] = field(default_factory=set)
    cursors: set[str] = field(default_factory=set)


class _Session:
    def __init__(self, strict: bool) -> None:
        self.strict = strict
        self.tasks: dict[str, _Task] = {}
        self.requests: dict[tuple[bool, str | int], _Request] = {}
        self.tokens: dict[tuple[bool, str | int], _Request] = {}
        self.continuations: dict[str, _Listing] = {}
        self.cancellations: list[tuple[int, _Request]] = []
        self.failures: dict[TaskRuleCode, int] = {}
        self.progress_events = 0
        self.index = 0

    def fail(self, rule: TaskRuleCode) -> None:
        self.failures.setdefault(rule, self.index)

    def observe(self, event: TaskTraceEvent) -> None:
        message = event.message
        client = event.direction == "client_to_server"
        method = message.get("method")
        params = _object(message.get("params"))
        key = _rpc_id(message.get("id"))
        if (
            ("jsonrpc" in message and message["jsonrpc"] != "2.0")
            or ("id" in message and key is None)
            or ("method" in message and not isinstance(method, str))
            or (isinstance(method, str) and ("result" in message or "error" in message))
            or (isinstance(method, str) and method.startswith("notifications/") and "id" in message)
        ):
            self.fail("TASK-001")
            return
        if method == "notifications/cancelled":
            target = _rpc_id(params.get("requestId"))
            request = self.requests.get((client, target)) if target is not None else None
            if (
                request is None
                or request.method == "initialize"
                or (request.replied and (self.strict or not request.active))
            ):
                self.fail("TASK-005")
            else:
                request.cancelled = True
                if (
                    request.method in _CREATE
                    and request.task is not None
                    and not request.task.closed
                ):
                    request.task.cancellation_requested = True
        elif method == "notifications/progress":
            self.progress(not client, params, event.timestamp_ms)
        elif not client and method == "notifications/tasks/status":
            fields = _task_fields(params)
            name = _label(fields.get("taskId"))
            state = fields.get("status")
            task = self.tasks.get(name) if name is not None else None
            if task is not None and task.closed:
                self.fail("TASK-004")
            self.status(task, state, event.timestamp_ms)
            if task is None and name is not None and state in _STATES:
                self.tasks[name] = _Task(state)
        elif isinstance(method, str) and key is not None:
            existing = self.requests.get((client, key))
            if existing is not None and not existing.replied:
                self.fail("TASK-001")
                return
            task = None
            if client and method in ("tasks/get", "tasks/result", "tasks/cancel"):
                task = self.tasks.get(_label(params.get("taskId")) or "")
            request = _Request(method, params, task)
            self.requests[client, key] = request
            if (
                self.strict
                and client
                and (method == "tasks/create" or (method == "tools/call" and "task" in params))
            ):
                self.validate_ttl(_task_fields(params))
            meta = _object(params.get("_meta"))
            if "progressToken" in meta:
                token = _identifier(meta["progressToken"])
                if token is None:
                    if self.strict:
                        self.fail("TASK-010")
                else:
                    owner = self.tokens.get((client, token))
                    if owner is not None and owner.active:
                        self.fail("TASK-010")
                    else:
                        self.tokens[client, token] = request
            if client and method == "tasks/cancel":
                if task is None:
                    self.fail("TASK-005")
                elif task.status not in _TERMINAL:
                    self.cancellations.append((self.index, request))
        elif method is None:
            request = self.requests.get((not client, key)) if key is not None else None
            if request is None:
                self.fail("TASK-001")
                return
            error = _object(message.get("error"))
            if ("result" in message) == ("error" in message) or (
                "error" in message
                and (
                    type(error.get("code")) is not int or not isinstance(error.get("message"), str)
                )
            ):
                if (
                    not self.strict
                    and request.method in ("tasks/get", "tasks/result")
                    and request.task is None
                ):
                    self.fail("TASK-007")
                else:
                    self.fail("TASK-001")
                return
            if request.replied and (
                self.strict or request.method not in _CREATE or request.task is None
            ):
                self.fail("TASK-001")
                return
            request.replied = True
            if "error" in message:
                return
            if request.cancelled:
                self.fail("TASK-006")
            if not client:
                self.reply(request, message, event.timestamp_ms)

    def progress(self, requester: bool, params: Frame, now: int) -> None:
        self.progress_events += 1
        token = _identifier(params.get("progressToken"))
        owner = self.tokens.get((requester, token)) if token is not None else None
        value = _number(params.get("progress"))
        total = _number(params.get("total"))
        if (
            owner is None
            or value is None
            or value < 0
            or ("total" in params and (total is None or total <= 0 or value > total))
            or (owner.progress is not None and value < owner.progress)
        ):
            self.fail("TASK-003")
        else:
            owner.progress = value
        related = _object(_object(params.get("_meta")).get("io.modelcontextprotocol/related-task"))
        task = self.tasks.get(_label(related.get("taskId")) or "")
        if task is not None and task.closed:
            self.fail("TASK-004")
        if owner is not None:
            result_task = (
                self.tasks.get(_label(owner.params.get("taskId")) or "")
                if owner.method == "tasks/result" and requester
                else None
            )
            if not owner.active or (result_task is not None and result_task.closed):
                self.fail("TASK-004")
            if owner.task is not None and owner.task.expired(now):
                self.fail("TASK-009")

    def status(self, task: _Task | None, state: Any, now: int) -> None:
        if state not in _STATES:
            self.fail("TASK-002")
            return
        if task is None:
            return
        if state in ("working", "completed") and task.expired(now):
            self.fail("TASK-009")
        if state == "completed" and (task.cancellation_requested or task.status == "cancelled"):
            self.fail("TASK-006")
        if task.status in _TERMINAL and state != task.status:
            self.fail("TASK-002")
        else:
            task.status = state

    def validate_ttl(self, fields: Frame) -> None:
        for key in ("ttlMs", "ttl"):
            if key not in fields or (self.strict and fields[key] is None):
                continue
            if type(fields[key]) is not int or fields[key] < 0:
                self.fail("TASK-001")

    def create(self, request: _Request, result: Frame, now: int) -> None:
        fields = _object(result.get("task"))
        name = _label(fields.get("taskId"))
        state = fields.get("status")
        task = self.tasks.get(name) if name is not None else None
        duplicate = task is not None and task.created_ms is not None
        if name is None or duplicate or state not in _ACTIVE:
            self.fail("TASK-001")
        if "status" in fields and state not in _STATES:
            self.fail("TASK-002")
        # Prefer the granted TTL. Some captures carry it only in the requested task parameters.
        limits = fields if "ttlMs" in fields or "ttl" in fields else _task_fields(request.params)
        ttl = limits.get("ttlMs", limits.get("ttl"))
        self.validate_ttl(limits)
        if name is not None and not duplicate:
            if task is None:
                task = self.tasks[name] = _Task(state if isinstance(state, str) else "")
            else:
                self.status(task, state, now)
            request.task = task
            task.created_ms = now
            task.ttl_ms = ttl if type(ttl) is int and ttl >= 0 else None
            task.cancellation_requested |= request.cancelled

    def page(self, result: Frame, previous_cursor: Any) -> None:
        previous = _label(previous_cursor)
        chain = self.continuations.pop(previous, None) if previous is not None else None
        if chain is None:
            chain = _Listing()
        if "nextCursor" in result:
            cursor = _label(result["nextCursor"])
            if (
                cursor is None
                or cursor == previous_cursor
                or cursor in chain.cursors
                or cursor in self.continuations
            ):
                self.fail("TASK-008")
            else:
                chain.cursors.add(cursor)
                self.continuations[cursor] = chain
        items = result.get("tasks")
        if not isinstance(items, list):
            self.fail("TASK-008")
            return
        for item in items:
            fields = _object(item)
            name = _label(fields.get("taskId"))
            state = fields.get("status")
            if "status" in fields and state not in _STATES:
                self.fail("TASK-002")
            if (
                name is None
                or name in chain.tasks
                or state not in _STATES
                or (name in self.tasks and state != self.tasks[name].status)
            ):
                self.fail("TASK-008")
            elif name not in self.tasks:
                self.tasks[name] = _Task(state)
            if name is not None:
                chain.tasks.add(name)

    def reply(self, request: _Request, message: Frame, now: int) -> None:
        method, task = request.method, request.task
        result = _object(message.get("result"))
        fields = _task_fields(result)
        state = fields.get("status")
        if method in _CREATE:
            if task is not None and "task" not in result:
                task.final_result = True
                if task.status == "cancelled" or task.cancellation_requested:
                    self.fail("TASK-006")
                if task.expired(now):
                    self.fail("TASK-009")
            elif method == "tasks/create" or "task" in result or "task" in request.params:
                self.create(request, result, now)
        elif method == "tasks/list":
            self.page(result, request.params.get("cursor"))
        elif method == "tasks/cancel" and task is not None:
            if (
                not isinstance(message["result"], dict)
                or ("task" in result and "status" not in fields)
                or ("taskId" in fields and fields["taskId"] != request.params.get("taskId"))
            ):
                self.fail("TASK-005")
            elif "status" in fields and state != "cancelled":
                if task.status not in _TERMINAL or state != task.status:
                    self.fail("TASK-005")
                self.status(task, state, now)
            else:
                task.cancellation_requested = True
                self.status(task, "cancelled", now)
        elif method in ("tasks/get", "tasks/result"):
            if task is None or (
                "taskId" in fields and fields["taskId"] != request.params.get("taskId")
            ):
                self.fail("TASK-007")
                return
            if method == "tasks/result":
                payload = "content" in result or "output" in result
                if task.status in _ACTIVE and (payload or state not in _ACTIVE):
                    self.fail("TASK-007")
                if task.status == "cancelled" or task.cancellation_requested:
                    self.fail("TASK-006")
                if (payload or state is None or state == "completed") and task.expired(now):
                    self.fail("TASK-009")
                if payload or state is None:
                    task.final_result = True
            if method == "tasks/get" or "status" in fields:
                self.status(task, state, now)


def check_tasks_conformance(trace: TasksTrace, *, strict: bool = False) -> TasksConformanceReport:
    """Evaluate a capture in order. Select strict=True for the 1.4.0 wire rules."""
    session = _Session(strict)
    for index, event in enumerate(trace.events):
        session.index = index
        session.observe(event)
    for index, request in session.cancellations:
        if not request.replied and request.task is not None and request.task.status != "cancelled":
            session.failures["TASK-005"] = min(index, session.failures.get("TASK-005", index))
    log = Ledger()
    for rule in TASK_FAULTS:
        index = session.failures.get(rule, -1)
        log.check(rule, "trace" if index < 0 else f"event[{index}]", index < 0, _PROBLEMS[rule])
    body = {
        "server_name": trace.server_name,
        "protocol_version": trace.protocol_version,
        "suite": log.result().model_dump(mode="json"),
        "passed": not session.failures,
        "failed_rules": sorted(session.failures),
        "observed_task_count": len(session.tasks),
        "observed_progress_events": session.progress_events,
    }
    return TasksConformanceReport.model_validate({**body, "report_sha256": sha256_canonical(body)})


def verify_tasks_conformance_report(report: TasksConformanceReport) -> bool:
    """Verify the entire document, including rule coverage and the verdict."""
    if not isinstance(report, TasksConformanceReport):
        return False
    try:
        # model_copy(update=...) bypasses validation, including for nested suite rows.
        checked = TasksConformanceReport.model_validate(
            report.model_dump(mode="python", warnings="error"), strict=True
        )
        rows = checked.suite.findings
        failed = tuple(sorted(row.rule for row in rows if row.status == "fail"))
        return (
            len(rows) == len(TASK_FAULTS)
            and {row.rule for row in rows} == set(TASK_FAULTS)
            and all(row.status in ("pass", "fail") and row.severity == "required" for row in rows)
            and checked.failed_rules == failed
            and checked.passed == (not failed) == (checked.suite.failures == 0)
            and checked.report_sha256
            == sha256_canonical(checked.model_dump(mode="json", exclude={"report_sha256"}))
        )
    except (ValueError, TypeError):
        return False


def reference_tasks_trace(fault: TaskRuleCode | None = None) -> TasksTrace:
    """Return a complete reference session, optionally with one isolated rule violation."""
    if fault is not None and fault not in TASK_FAULTS:
        raise ValueError("Unknown task fault")
    events: list[TaskTraceEvent] = []

    def emit(direction: _Direction, **message: Any) -> None:
        events.append(
            TaskTraceEvent(
                direction=direction, timestamp_ms=len(events), message={"jsonrpc": "2.0", **message}
            )
        )

    def call(key: int, method: str, **params: Any) -> None:
        emit("client_to_server", id=key, method=method, params=params)

    def reply(key: int, **result: Any) -> None:
        emit("server_to_client", id=key, result=result)

    def notify(method: str, **params: Any) -> None:
        emit("server_to_client", method="notifications/" + method, params=params)

    version = "2025-11-25"
    call(
        1,
        "initialize",
        protocolVersion=version,
        capabilities={},
        clientInfo={"name": "observer", "version": "1"},
    )
    reply(
        1,
        protocolVersion=version,
        capabilities={"tasks": {"list": {}, "cancel": {}}},
        serverInfo={"name": "archive", "version": "1"},
    )
    emit("client_to_server", method="notifications/initialized")

    first = {"taskId": "catalogue", "status": "working"}
    second = {"taskId": "index", "status": "working"}
    call(2, "tasks/create", _meta={"progressToken": "scan"}, ttlMs=100)
    ttl = -1 if fault == "TASK-001" else 0 if fault == "TASK-009" else 100
    reply(2, task={**first, "ttlMs": ttl})
    notify("progress", progressToken="scan", progress=1, total=4)
    notify("progress", progressToken="scan", progress=0 if fault == "TASK-003" else 4, total=4)
    if fault == "TASK-002":
        notify("tasks/status", taskId="catalogue", status="unknown")
    call(3, "tasks/get", taskId="catalogue")
    reply(3, **first)
    call(
        4,
        "tools/call",
        name="index",
        arguments={},
        task={"ttl": 100},
        _meta={"progressToken": "scan" if fault == "TASK-010" else "build"},
    )
    reply(4, task={**second, "ttl": 100})
    call(5, "tasks/list")
    reply(5, tasks=[first], nextCursor="page2")
    call(6, "tasks/list", cursor="page2")
    if fault == "TASK-008":
        reply(6, tasks=[second], nextCursor="page2")
    else:
        reply(6, tasks=[second])

    notify("tasks/status", taskId="catalogue", status="completed")
    call(7, "tasks/result", taskId="catalogue")
    reply(7, content=[{"type": "text", "text": "Catalogue ready"}])
    call(8, "tasks/cancel", taskId="index")
    reply(8, taskId="index", status="cancelled")
    if fault == "TASK-004":
        notify("progress", progressToken="scan", progress=4, total=4)
    elif fault == "TASK-005":
        emit("client_to_server", method="notifications/cancelled", params={"requestId": 1})
    elif fault in ("TASK-006", "TASK-007"):
        call(9, "tasks/result", taskId="index" if fault == "TASK-006" else "missing")
        reply(9, content=[])
    return TasksTrace(server_name="archive", protocol_version=version, events=tuple(events))
