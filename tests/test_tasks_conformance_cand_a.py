"""Black-box tests for ordered MCP task, cancellation and progress traces."""

import hashlib
import json
from itertools import product
from typing import Any, Literal, cast, get_args

import pytest
from pydantic import ValidationError

from mcp_conformance_kit import tasks_conformance
from mcp_conformance_kit.tasks_conformance import (
    TASK_FAULTS,
    TaskRuleCode,
    TasksConformanceReport,
    TaskState,
    TasksTrace,
    TaskTraceEvent,
    check_tasks_conformance,
    reference_tasks_trace,
    verify_tasks_conformance_report,
)

RULES = tuple(f"TASK-{i:03}" for i in range(1, 11))
ACTIVE = ("working", "input_required")
TERMINAL = ("completed", "failed", "cancelled")
BAD_NUMBERS: list[Any] = [True, False, None, "1", [], {}, float("nan"), float("inf"), -float("inf")]
ERROR = {"code": -32602, "message": "Invalid parameters"}


def event(
    direction: Literal["client_to_server", "server_to_client"], at: int, **message: Any
) -> TaskTraceEvent:
    return TaskTraceEvent(
        direction=direction, timestamp_ms=at, message={"jsonrpc": "2.0", **message}
    )


def call(key: Any, method: str, at: int = 0, **params: Any) -> TaskTraceEvent:
    return event("client_to_server", at, id=key, method=method, params=params)


def response(key: Any, at: int = 0, **fields: Any) -> TaskTraceEvent:
    return event("server_to_client", at, id=key, **fields)


def notify(method: str, at: int = 0, **params: Any) -> TaskTraceEvent:
    return event("server_to_client", at, method="notifications/" + method, params=params)


def create(**overrides: Any) -> tuple[TaskTraceEvent, ...]:
    task = {"taskId": "t", "status": "working", **overrides}
    return call(1, "tasks/create", _meta={"progressToken": "p"}), response(1, result={"task": task})


def progress(value: Any, token: Any = "p", at: int = 0, **fields: Any) -> TaskTraceEvent:
    return notify("progress", at, progressToken=token, progress=value, **fields)


def status(state: Any, at: int = 0) -> TaskTraceEvent:
    return notify("tasks/status", at, taskId="t", status=state)


def cancel(key: Any) -> TaskTraceEvent:
    return event("client_to_server", 0, method="notifications/cancelled", params={"requestId": key})


def run(*events: TaskTraceEvent) -> TasksConformanceReport:
    return check_tasks_conformance(TasksTrace(server_name="test", events=events))


def digest(body: dict[str, Any]) -> str:
    wire = json.dumps(
        body, ensure_ascii=True, allow_nan=False, sort_keys=True, separators=(",", ":")
    )
    return hashlib.sha256(wire.encode("ascii")).hexdigest()


def test_public_contract() -> None:
    assert set(tasks_conformance.__all__) == {
        "TaskRuleCode",
        "TASK_FAULTS",
        "TaskState",
        "TaskTraceEvent",
        "TasksTrace",
        "TasksConformanceReport",
        "check_tasks_conformance",
        "reference_tasks_trace",
        "verify_tasks_conformance_report",
    }
    assert TASK_FAULTS == get_args(TaskRuleCode) == RULES
    assert set(get_args(TaskState)) == {*ACTIVE, *TERMINAL}


@pytest.mark.parametrize("fault", (None, *TASK_FAULTS))
def test_reference_and_signed_report(fault: TaskRuleCode | None) -> None:
    trace = reference_tasks_trace(fault)
    original = trace.model_dump_json()
    report = check_tasks_conformance(trace)
    assert trace.model_dump_json() == original == reference_tasks_trace(fault).model_dump_json()
    assert check_tasks_conformance(TasksTrace.model_validate_json(original)) == report
    expected = () if fault is None else (fault,)
    assert report.failed_rules == expected
    assert report.passed is (fault is None)
    assert {row.rule for row in report.suite.findings} == set(RULES)
    assert {row.rule for row in report.suite.findings if row.status == "fail"} == set(expected)
    assert report.report_sha256 == digest(report.model_dump(mode="json", exclude={"report_sha256"}))
    assert verify_tasks_conformance_report(
        TasksConformanceReport.model_validate_json(report.model_dump_json())
    )


def test_clean_reference_exercises_the_protocol() -> None:
    trace = reference_tasks_trace()
    report = check_tasks_conformance(trace)
    methods = [e.message.get("method") for e in trace.events]
    assert {
        "initialize",
        "tasks/create",
        "tasks/get",
        "tasks/list",
        "tasks/result",
        "tasks/cancel",
    } <= set(methods)
    assert methods.count("tasks/list") >= 2
    assert methods.count("notifications/progress") == report.observed_progress_events >= 2
    assert report.observed_task_count >= 2


def test_unsupported_reference_fault() -> None:
    with pytest.raises(ValueError):
        reference_tasks_trace(cast(TaskRuleCode, "TASK-011"))


@pytest.mark.parametrize("bad", [True, False, -1, 0.0, "0", None])
def test_timestamp_is_exact_nonnegative_integer(bad: Any) -> None:
    with pytest.raises(ValidationError):
        event("server_to_client", bad)


@pytest.mark.parametrize("name", ["", " \t", None, 1])
def test_server_name_rejects_empty_or_non_string(name: Any) -> None:
    with pytest.raises(ValidationError):
        TasksTrace(server_name=name, events=())


def test_empty_session_and_trimmed_name() -> None:
    trace = TasksTrace(server_name="  Example  ", events=())
    result = check_tasks_conformance(trace)
    assert result.server_name == trace.server_name == "Example"
    assert result.protocol_version == trace.protocol_version == "2025-11-25"
    assert result.passed and not result.failed_rules
    assert result.observed_task_count == result.observed_progress_events == 0
    assert {row.rule for row in result.suite.findings} == set(RULES)


def test_order_is_capture_order_even_when_timestamps_decrease() -> None:
    trace = TasksTrace(
        server_name="例",
        protocol_version="custom",
        events=(
            call(1, "ping", at=12, _meta={"progressToken": "p"}),
            progress(0, at=3),
        ),
    )
    report = check_tasks_conformance(trace)
    assert report.passed and report.protocol_version == "custom"
    assert report.report_sha256 == digest(report.model_dump(mode="json", exclude={"report_sha256"}))


@pytest.mark.parametrize("method", ["tasks/create", "tools/call"])
@pytest.mark.parametrize("name", ["", " ", False, None, [], 1])
def test_bad_task_identifier(method: str, name: Any) -> None:
    report = run(
        call(7, method), response(7, result={"task": {"taskId": name, "status": "working"}})
    )
    assert report.failed_rules == ("TASK-001",)


@pytest.mark.parametrize("state", TERMINAL)
def test_initial_state_must_be_active(state: str) -> None:
    assert run(*create(status=state)).failed_rules == ("TASK-001",)


@pytest.mark.parametrize("field", ["ttl", "ttlMs"])
@pytest.mark.parametrize("bad", [*BAD_NUMBERS, -1, 1.5])
def test_invalid_granted_ttl(field: str, bad: Any) -> None:
    assert run(*create(**{field: bad})).failed_rules == ("TASK-001",)


@pytest.mark.parametrize("task", [None, False, [], {}, {"taskId": "t"}, {"status": "working"}])
def test_incomplete_creation_result(task: Any) -> None:
    assert (
        "TASK-001" in run(call(1, "tasks/create"), response(1, result={"task": task})).failed_rules
    )


def test_plain_tool_and_rejected_creation_do_not_create_tasks() -> None:
    result = run(
        call(1, "tools/call"),
        response(1, result={"content": []}),
        call(2, "tasks/create"),
        response(2, error=ERROR),
    )
    assert result.passed and result.observed_task_count == 0


def test_duplicate_creation_even_after_terminal() -> None:
    result = run(*create(), status("completed"), *create())
    assert result.failed_rules == ("TASK-001",) and result.observed_task_count == 1


@pytest.mark.parametrize(("before", "after"), list(product(ACTIVE, (*ACTIVE, *TERMINAL))))
def test_transitions_from_active_states(before: str, after: str) -> None:
    assert run(*create(status=before), status(after)).passed


@pytest.mark.parametrize(("before", "after"), list(product(TERMINAL, (*ACTIVE, *TERMINAL))))
def test_terminal_is_immutable_but_can_be_polled(before: str, after: str) -> None:
    rules = run(
        *create(),
        status(before),
        call(2, "tasks/get", taskId="t"),
        response(2, result={"taskId": "t", "status": after}),
    ).failed_rules
    expected = [] if before == after else ["TASK-002"]
    if (before, after) == ("cancelled", "completed"):
        expected.append("TASK-006")
    assert list(rules) == expected


@pytest.mark.parametrize("state", ["waiting", True, [], {}, None])
def test_unknown_state_in_notification_and_get(state: Any) -> None:
    assert run(*create(), status(state)).failed_rules == ("TASK-002",)
    assert run(
        *create(),
        call(2, "tasks/get", taskId="t"),
        response(2, result={"task": {"taskId": "t", "status": state}}),
    ).failed_rules == ("TASK-002",)


def test_terminal_notifications_and_attempted_resurrection() -> None:
    assert run(*create(), status("completed"), status("working")).failed_rules == (
        "TASK-002",
        "TASK-004",
    )
    assert run(*create(), status("failed"), progress(0)).failed_rules == ("TASK-004",)


def test_terminal_first_observed_in_notification() -> None:
    assert run(status("failed"), status("working")).failed_rules == ("TASK-002", "TASK-004")


def test_early_final_payload_closes_task_notifications() -> None:
    prefix = *create(), call(2, "tasks/result", taskId="t"), response(2, result={"output": 1})
    for late in (status("working"), progress(1)):
        assert run(*prefix, late).failed_rules == ("TASK-004", "TASK-007")


def test_in_flight_read_of_terminal_task_still_owns_its_request_token() -> None:
    trace = (
        *create(),
        status("completed"),
        call(2, "tasks/get", taskId="t", _meta={"progressToken": "read"}),
    )
    assert run(*trace, call(3, "ping", _meta={"progressToken": "read"})).failed_rules == (
        "TASK-010",
    )


@pytest.mark.parametrize("token", [True, False, 0.0, "", " ", None, [], {}])
def test_invalid_progress_tokens_never_register(token: Any) -> None:
    r = run(call(1, "ping", _meta={"progressToken": token}), progress(0, token))
    assert r.failed_rules == ("TASK-003",) and r.observed_progress_events == 1


@pytest.mark.parametrize("token", [0, -1, 123, "0", "token"])
def test_integer_and_string_tokens_register(token: Any) -> None:
    assert run(call(1, "ping", _meta={"progressToken": token}), progress(0, token)).passed


@pytest.mark.parametrize("bad", [*BAD_NUMBERS, -0.5])
def test_progress_must_be_finite_nonnegative_number(bad: Any) -> None:
    assert run(*create(), progress(bad)).failed_rules == ("TASK-003",)


@pytest.mark.parametrize("bad", [*BAD_NUMBERS, -1, 0, 0.0])
def test_total_must_be_positive_and_finite(bad: Any) -> None:
    assert run(*create(), progress(0, total=bad)).failed_rules == ("TASK-003",)


@pytest.mark.parametrize(
    ("values", "total", "ok"),
    [
        ([0, 0.0, 2.5], 2.5, True),
        ([2.5, 2.25], 3, False),
        ([0, 4], 3.5, False),
        ([2**54 + 1, 2**54], 2**55, False),
        ([10**400], 10**400, True),
    ],
)
def test_progress_order_and_total_boundaries(
    values: list[int | float], total: float, ok: bool
) -> None:
    assert run(*create(), *(progress(v, total=total) for v in values)).passed is ok


def test_registration_precedes_notification_and_requires_a_client_request() -> None:
    assert run(progress(0), *create()).failed_rules == ("TASK-003",)
    for frame in [
        event("client_to_server", 0, method="hello", params={"_meta": {"progressToken": "p"}}),
        event("server_to_client", 0, id=1, method="ping", params={"_meta": {"progressToken": "p"}}),
        call(1, "ping", progressToken="p"),
    ]:
        assert run(frame, progress(1)).failed_rules == ("TASK-003",)


@pytest.mark.parametrize("reply", [{"result": {}}, {"error": ERROR}, {"result": None}])
def test_late_progress_after_plain_final_response(reply: dict[str, Any]) -> None:
    assert run(
        call(1, "ping", _meta={"progressToken": "p"}), response(1, **reply), progress(1)
    ).failed_rules == ("TASK-004",)


def test_interleaved_progress_is_correlated_by_typed_ids_not_request_order() -> None:
    requests = (
        call(1, "ping", _meta={"progressToken": 1}),
        call("1", "ping", _meta={"progressToken": "1"}),
    )
    events = (
        *requests,
        progress(9, 1),
        progress(0, "1"),
        response("1", error=ERROR),
        progress(10, 1),
    )
    assert run(*events).passed
    assert run(*events, progress(1, "1")).failed_rules == ("TASK-004",)


@pytest.mark.parametrize("target", [True, False, [], {}, "unknown", None, 1.0])
def test_bad_notification_cancellation_id(target: Any) -> None:
    assert run(call(1, "ping"), cancel(target)).failed_rules == ("TASK-005",)


def test_initialize_cannot_be_cancelled_and_future_request_is_unknown() -> None:
    assert run(call("boot", "initialize"), cancel("boot")).failed_rules == ("TASK-005",)
    assert run(cancel(8), call(8, "ping")).failed_rules == ("TASK-005",)


@pytest.mark.parametrize("target", [0, "request"])
def test_request_cancellation_race(target: str | int) -> None:
    prefix = call(target, "tools/call"), cancel(target)
    assert run(*prefix, response(target, result={"content": []})).failed_rules == ("TASK-006",)
    assert run(*prefix, response(target, error=ERROR)).passed


def test_cancellation_is_scoped_to_request_direction_and_identity() -> None:
    server_call = event("server_to_client", 0, id=7, method="sampling/createMessage")
    assert run(server_call, cancel(7)).failed_rules == ("TASK-005",)
    assert run(
        call(7, "ping"), server_call, cancel(7), event("client_to_server", 0, id=7, result={})
    ).passed


def test_unknown_task_and_ignored_cancel() -> None:
    assert run(call(2, "tasks/cancel", taskId="other"), response(2, error=ERROR)).failed_rules == (
        "TASK-005",
    )
    prefix = *create(), call(2, "tasks/cancel", taskId="t")
    assert run(*prefix).failed_rules == ("TASK-005",)
    assert run(*prefix, response(2, result={"taskId": "t", "status": "working"})).failed_rules == (
        "TASK-005",
    )
    assert run(*prefix, status("cancelled")).passed


@pytest.mark.parametrize(
    "ack", [{}, {"status": "cancelled"}, {"task": {"taskId": "t", "status": "cancelled"}}]
)
def test_successful_cancellation_precludes_a_successful_result(ack: dict[str, Any]) -> None:
    prefix = (
        *create(),
        call(2, "tasks/cancel", taskId="t"),
        response(2, result=ack),
        call(3, "tasks/result", taskId="t"),
    )
    assert run(*prefix, response(3, result={"output": 1})).failed_rules == ("TASK-006",)
    assert run(*prefix, response(3, error=ERROR)).passed


def test_cancelled_creator_cannot_finish_its_task() -> None:
    assert run(*create(), cancel(1), status("completed")).failed_rules == ("TASK-006",)


def test_final_tool_success_after_task_cancellation() -> None:
    assert run(
        call(1, "tools/call"),
        response(1, result={"task": {"taskId": "t", "status": "working"}}),
        status("cancelled"),
        response(1, result={"content": []}),
    ).failed_rules == ("TASK-006",)


@pytest.mark.parametrize("ack", [{"taskId": "other", "status": "cancelled"}, {"task": None}])
def test_invalid_cancel_ack_cannot_change_the_requested_task(ack: dict[str, Any]) -> None:
    assert run(
        *create(), call(2, "tasks/cancel", taskId="t"), response(2, result=ack), status("working")
    ).failed_rules == ("TASK-005",)


def test_page_discovery_then_lookup_and_creation_ack() -> None:
    first, ack = create()
    listed = response(2, result={"tasks": [{"taskId": "t", "status": "working"}]})
    assert run(
        first,
        call(2, "tasks/list"),
        listed,
        call(3, "tasks/get", taskId="t"),
        response(3, result={"taskId": "t", "status": "working"}),
        ack,
    ).passed


@pytest.mark.parametrize("method", ["tasks/get", "tasks/result"])
@pytest.mark.parametrize(
    "reply",
    [
        {"result": {}},
        {"result": None},
        {},
        {"error": None},
        {"error": {}},
        {"error": {"code": True, "message": "bad"}},
        {"error": ERROR, "result": {}},
    ],
)
def test_unknown_lookup_requires_exclusive_rpc_error(method: str, reply: dict[str, Any]) -> None:
    assert run(call(1, method, taskId="missing"), response(1, **reply)).failed_rules == (
        "TASK-007",
    )
    assert run(call(1, method, taskId="missing"), response(1, error=ERROR)).passed


@pytest.mark.parametrize("initial", ACTIVE)
@pytest.mark.parametrize(
    ("reply", "ok"),
    [
        ({"content": []}, False),
        ({"output": None}, False),
        ({"status": "completed"}, False),
        ({}, False),
        ({"status": "working", "output": 0}, False),
        ({"task": {"status": "input_required"}}, True),
        ({"status": "working"}, True),
    ],
)
def test_early_result_only_allows_explicit_nonterminal_status(
    initial: str, reply: dict[str, Any], ok: bool
) -> None:
    r = run(*create(status=initial), call(2, "tasks/result", taskId="t"), response(2, result=reply))
    assert r.failed_rules == (() if ok else ("TASK-007",))


def test_pending_lookup_checks_state_at_response_but_identity_at_request() -> None:
    assert run(
        *create(),
        call(2, "tasks/result", taskId="t"),
        status("completed"),
        response(2, result={"output": 42}),
    ).passed
    assert run(
        call(2, "tasks/get", taskId="t"),
        *create(),
        response(2, result={"taskId": "t", "status": "working"}),
    ).failed_rules == ("TASK-007",)


@pytest.mark.parametrize(
    "items",
    [
        [{"taskId": "t", "status": "working"}] * 2,
        [{"taskId": "t", "status": "completed"}],
        [{"status": "working"}],
        [None],
        None,
        {},
    ],
)
def test_list_rejects_bad_shape_duplicates_or_stale_state(items: Any) -> None:
    assert run(
        *create(), call(2, "tasks/list"), response(2, result={"tasks": items})
    ).failed_rules == ("TASK-008",)


def test_pagination_detects_nonadjacent_cycle_and_tracks_latest_authoritative_state() -> None:
    prefix = (
        *create(),
        call(2, "tasks/list"),
        response(2, result={"tasks": [], "nextCursor": "A"}),
        status("input_required"),
        call(3, "tasks/list", cursor="A"),
        response(
            3, result={"tasks": [{"taskId": "t", "status": "input_required"}], "nextCursor": "B"}
        ),
        call(4, "tasks/list", cursor="B"),
    )
    assert run(*prefix, response(4, result={"tasks": []})).passed
    assert run(*prefix, response(4, result={"tasks": [], "nextCursor": "A"})).failed_rules == (
        "TASK-008",
    )


@pytest.mark.parametrize("ttl", [0, 1, 2**65])
@pytest.mark.parametrize("delta", [0, 1])
@pytest.mark.parametrize("kind", ["progress", "working", "completed", "get"])
def test_expiry_is_strict_and_starts_at_creation_response(ttl: int, delta: int, kind: str) -> None:
    now = 11 + ttl + delta
    events = [
        call(1, "tasks/create", _meta={"progressToken": "p"}),
        response(1, 11, result={"task": {"taskId": "t", "status": "working", "ttlMs": ttl}}),
    ]
    if kind == "progress":
        events.append(progress(1, at=now))
    elif kind == "get":
        events.extend(
            [
                call(2, "tasks/get", at=now, taskId="t"),
                response(2, now, result={"status": "working"}),
            ]
        )
    else:
        events.append(status(kind, now))
    assert run(*events).failed_rules == (() if delta == 0 else ("TASK-009",))


def test_ttl_allows_expiry_failure_but_rejects_expired_result() -> None:
    assert run(*create(ttlMs=1), status("failed", 2)).passed
    assert run(
        *create(ttl=1),
        status("completed", 1),
        call(2, "tasks/result", at=2, taskId="t"),
        response(2, 2, result={"content": []}),
    ).failed_rules == ("TASK-009",)
    assert run(*create(), progress(0, at=10**25)).passed


@pytest.mark.parametrize("release", ["completed", "failed", "cancelled", "reply", "error"])
def test_token_reuse_restarts_progress_after_release(release: str) -> None:
    prefix = (
        (*create(), progress(20), status(release))
        if release in TERMINAL
        else (
            call(1, "ping", _meta={"progressToken": "p"}),
            progress(20),
            response(1, error=ERROR) if release == "error" else response(1, result={}),
        )
    )
    assert run(*prefix, call(3, "ping", _meta={"progressToken": "p"}), progress(0)).passed


def test_concurrent_token_reuse_before_and_after_creation_ack() -> None:
    first, ack = create()
    collision = call(3, "ping", _meta={"progressToken": "p"})
    assert run(first, collision).failed_rules == ("TASK-010",)
    assert run(first, ack, collision).failed_rules == ("TASK-010",)


def test_reused_request_id_does_not_orphan_active_task_token() -> None:
    assert run(
        *create(),
        call(1, "ping"),
        response(1, result={}),
        progress(1),
        call(2, "ping", _meta={"progressToken": "p"}),
    ).failed_rules == ("TASK-010",)


def test_independent_faults_are_sorted_unique_and_each_has_a_failed_finding() -> None:
    report = run(
        *create(ttlMs=0),
        progress(3, at=1),
        progress(2, at=1),
        progress(1, at=1),
        cancel("unknown"),
        status("failed", 1),
        status("working", 2),
    )
    expected = ("TASK-002", "TASK-003", "TASK-004", "TASK-005", "TASK-009")
    assert report.failed_rules == expected
    assert set(expected) == {row.rule for row in report.suite.findings if row.status == "fail"}
    assert verify_tasks_conformance_report(report)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("server_name", "changed"),
        ("protocol_version", "other"),
        ("passed", False),
        ("observed_task_count", 0),
        ("observed_progress_events", 0),
        ("failed_rules", ("TASK-003",)),
        ("report_sha256", "0" * 64),
        ("report_sha256", "z" * 64),
        ("suite", None),
    ],
)
def test_tampered_report_fails_closed(field: str, value: Any) -> None:
    report = check_tasks_conformance(reference_tasks_trace())
    assert not verify_tasks_conformance_report(report.model_copy(update={field: value}))


@pytest.mark.parametrize(
    "change",
    [
        "passed",
        "missing",
        "extra",
        "unsorted",
        "duplicate",
        "rows",
        "unknown_rule",
        "all_pass",
        "skip",
    ],
)
def test_rehash_cannot_hide_inconsistent_verdict_or_suite(change: str) -> None:
    report = run(progress(0), cancel(11))
    body = report.model_dump(mode="json", exclude={"report_sha256"})
    rows = body["suite"]["findings"]
    if change == "passed":
        body["passed"] = True
    elif change == "missing":
        body["failed_rules"] = []
    elif change == "extra":
        body["failed_rules"].append("TASK-008")
    elif change == "unsorted":
        body["failed_rules"].reverse()
    elif change == "duplicate":
        body["failed_rules"].append("TASK-005")
    elif change == "rows":
        rows[:] = [r for r in rows if r["rule"] != "TASK-001"]
    elif change == "unknown_rule":
        rows[0]["rule"] = "TASK-999"
    elif change == "all_pass":
        for row in rows:
            row["status"] = "pass"
    else:
        next(r for r in rows if r["rule"] == "TASK-001")["status"] = "skip"
    forged = TasksConformanceReport.model_validate({**body, "report_sha256": digest(body)})
    assert not verify_tasks_conformance_report(forged)
