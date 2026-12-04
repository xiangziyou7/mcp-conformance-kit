"""Wire-level regressions for the TEX 24 hybrid task checker."""

import pytest

from mcp_conformance_kit import (
    TASK_FAULTS,
    TasksConformanceReport,
    TasksTrace,
    TaskTraceEvent,
    canonical_json,
    check_tasks_conformance,
    reference_tasks_trace,
    sha256_canonical,
    verify_tasks_conformance_report,
)
from mcp_conformance_kit.tasks_conformance import _Session

CLIENT = "client_to_server"
SERVER = "server_to_client"
DIRECTIONS = [(CLIENT, SERVER), (SERVER, CLIENT)]
BAD_IDS = [True, False, 1.0, None, [], {}]
END_STATES = ["completed", "failed", "cancelled"]
RPC_ERROR = {"code": -32602, "message": "Invalid params"}
RELATED = "io.modelcontextprotocol/related-task"


def event(direction, message, at=0):
    return TaskTraceEvent(
        direction=direction, timestamp_ms=at, message={"jsonrpc": "2.0", **message}
    )


def call(key=1, method="ping", direction=CLIENT, **params):
    return event(direction, {"id": key, "method": method, "params": params})


def start(key=1, token="p", direction=CLIENT, method="ping", **params):
    return call(key, method, direction, _meta={"progressToken": token}, **params)


def reply(key=1, direction=SERVER, at=0, **body):
    return event(direction, {"id": key, **body}, at)


def notify(method, params, direction=SERVER, at=0):
    return event(direction, {"method": "notifications/" + method, "params": params}, at)


def progress(value, token="p", direction=SERVER, at=0, **extra):
    return notify("progress", {"progressToken": token, "progress": value, **extra}, direction, at)


def creation(granted=None, requested=None, at=0):
    task = {"taskId": "t", "status": "working", **(granted or {})}
    return start(method="tasks/create", **(requested or {})), reply(result={"task": task}, at=at)


def status(state, task_id="t", at=0):
    return notify("tasks/status", {"taskId": task_id, "status": state}, at=at)


def check(*events):
    return check_tasks_conformance(TasksTrace(server_name="fixture", events=events), strict=True)


@pytest.mark.parametrize(("sender", "receiver"), DIRECTIONS)
@pytest.mark.parametrize("key", BAD_IDS)
def test_invalid_request_id_never_registers(sender, receiver, key):
    assert check(start(key, direction=sender)).failed_rules == ("TASK-001",)
    report = check(start(key, direction=sender), progress(0, direction=receiver))
    assert report.failed_rules == ("TASK-001", "TASK-003")


@pytest.mark.parametrize(("sender", "receiver"), DIRECTIONS)
@pytest.mark.parametrize("key", [*BAD_IDS, "1", 77])
def test_invalid_or_unmatched_reply_preserves_live_operation(sender, receiver, key):
    prefix = start(direction=sender), reply(key, receiver, result={})
    assert check(*prefix, progress(7, direction=receiver)).failed_rules == ("TASK-001",)
    report = check(*prefix, reply(1, receiver, result={}), progress(7, direction=receiver))
    assert report.failed_rules == ("TASK-001", "TASK-004")


@pytest.mark.parametrize(("sender", "receiver"), DIRECTIONS)
@pytest.mark.parametrize(
    "body",
    [
        {},
        {"result": None, "error": RPC_ERROR},
        {"error": None},
        {"error": []},
        {"error": {}},
        {"error": {"message": "x"}},
        {"error": {"code": 0}},
        {"error": {"code": False, "message": "x"}},
        {"error": {"code": 2.0, "message": "x"}},
        {"error": {"code": 1, "message": None}},
        {"error": {"code": 1, "message": {}}},
        {"jsonrpc": "1.0", "result": {}},
        {"method": None, "result": {}},
    ],
)
def test_malformed_reply_then_progress_and_valid_final_error(sender, receiver, body):
    prefix = start(direction=sender), reply(1, receiver, **body), progress(3, direction=receiver)
    assert check(*prefix).failed_rules == ("TASK-001",)
    after = check(*prefix, reply(1, receiver, error=RPC_ERROR), progress(4, direction=receiver))
    assert after.failed_rules == ("TASK-001", "TASK-004")


@pytest.mark.parametrize(("sender", "receiver"), DIRECTIONS)
@pytest.mark.parametrize(
    "frame",
    [
        {"method": "ping", "jsonrpc": None},
        {"method": "ping", "jsonrpc": 2},
        {"method": False},
        {"method": 7},
        {"method": []},
        {"method": {}},
        {"method": "ping", "result": {}},
        {"method": "ping", "error": RPC_ERROR},
        {"method": "notifications/progress"},
        {"method": "notifications/cancelled"},
    ],
)
def test_invalid_envelope_has_no_side_effects(sender, receiver, frame):
    malformed = event(
        sender, {"id": 2, "params": {"requestId": 1, "_meta": {"progressToken": "p"}}, **frame}
    )
    report = check(start(direction=sender), malformed, progress(1, direction=receiver))
    assert report.failed_rules == ("TASK-001",)
    assert report.observed_progress_events == 1


@pytest.mark.parametrize(("sender", "receiver"), DIRECTIONS)
@pytest.mark.parametrize("key", [0, 1, -6, "1", ""])
def test_duplicate_request_preserves_original_owner_and_high_water(sender, receiver, key):
    prefix = (
        start(key, direction=sender),
        progress(8, direction=receiver),
        start(key, "other", sender),
    )
    assert check(*prefix, progress(1, direction=receiver)).failed_rules == ("TASK-001", "TASK-003")
    assert check(*prefix, progress(0, "other", receiver)).failed_rules == ("TASK-001", "TASK-003")
    assert check(
        *prefix, reply(key, receiver, result={}), progress(8, direction=receiver)
    ).failed_rules == ("TASK-001", "TASK-004")


@pytest.mark.parametrize("token", [0, -2, "0", "p"])
@pytest.mark.parametrize(("sender", "receiver"), DIRECTIONS)
def test_both_directions_reuse_id_and_token_independently(token, sender, receiver):
    prefix = (
        start(1, token, sender),
        start(1, token, receiver),
        progress(90, token, receiver),
        progress(1, token, sender),
        reply(1, receiver, result={}),
    )
    r = check(*prefix, progress(2, token, sender))
    assert r.passed and r.observed_progress_events == 3
    late = check(*prefix, progress(91, token, receiver))
    assert late.failed_rules == ("TASK-004",) and late.observed_progress_events == 3


@pytest.mark.parametrize(
    "steps",
    [
        [50, 40, 41, 60],
        [2**100 + 1, 2**100, float(2**100), 2**100 + 2],
        [10**400 + 1, 10**400, 10**400 - 1, 10**400 + 1],
        [0.5, 0.25, 0.375, 0.5],
    ],
)
def test_each_regression_is_flagged_even_with_first_finding_aggregation(steps):
    # The public report retains only the first failing event. Observe each rule evaluation.
    session = _Session(strict=True)
    session.observe(start())
    for index, value in enumerate(steps):
        session.failures.clear()
        session.observe(progress(value))
        assert ("TASK-003" in session.failures) == (index in (1, 2))


@pytest.mark.parametrize(
    ("value", "total", "ok"),
    [
        (2**100 + 1, 2**100, False),
        (2**100 + 1, float(2**100), False),
        (float(2**100), 2**100 - 1, False),
        (2**100, float(2**100), True),
        (10**400, 10**400 + 1, True),
        (10**400 + 1, 10**400, False),
    ],
)
def test_exact_total_bound(value, total, ok):
    assert check(start(), progress(value, total=total)).failed_rules == (
        () if ok else ("TASK-003",)
    )


@pytest.mark.parametrize("state", END_STATES)
@pytest.mark.parametrize("source", ["status", "get"])
def test_pending_result_token_observes_terminal_transition(state, source):
    prefix = (*creation(), start(2, "r", method="tasks/result", taskId="t"), progress(0, "r"))
    terminal = (
        (status(state),)
        if source == "status"
        else (call(3, "tasks/get", taskId="t"), reply(3, result={"taskId": "t", "status": state}))
    )
    assert check(*prefix, *terminal).passed
    assert check(*prefix, *terminal, progress(1, "r")).failed_rules == ("TASK-004",)


@pytest.mark.parametrize("state", END_STATES)
@pytest.mark.parametrize(("sender", "receiver"), DIRECTIONS)
def test_explicit_related_task_links_progress_to_terminal_task(state, sender, receiver):
    prefix = *creation(), start(2, "r", sender), status(state)
    assert check(*prefix, progress(1, "r", receiver, _meta={RELATED: {"taskId": "other"}})).passed
    assert check(
        *prefix, progress(1, "r", receiver, _meta={RELATED: {"taskId": "t"}})
    ).failed_rules == ("TASK-004",)


def test_result_requested_before_first_status_still_has_related_task_identity():
    assert check(
        start(method="tasks/result", taskId="t"), status("completed"), progress(1)
    ).failed_rules == ("TASK-004",)


@pytest.mark.parametrize(("sender", "receiver"), DIRECTIONS)
@pytest.mark.parametrize("body", [{"result": None}, {"result": {}}, {"error": RPC_ERROR}])
def test_cancelling_completed_request_in_its_own_namespace(sender, receiver, body):
    prefix = start(direction=sender), call(1, direction=receiver), reply(1, receiver, **body)
    assert check(*prefix, notify("cancelled", {"requestId": 1}, sender)).failed_rules == (
        "TASK-005",
    )
    assert check(*prefix, notify("cancelled", {"requestId": 1}, receiver)).passed


def test_creation_ack_finishes_rpc_while_task_can_still_report_progress():
    assert check(
        *creation(), notify("cancelled", {"requestId": 1}, CLIENT), progress(1)
    ).failed_rules == ("TASK-005",)


def test_empty_string_rpc_id_can_be_cancelled_while_pending():
    cancelled = notify("cancelled", {"requestId": ""}, CLIENT)
    assert check(call(""), cancelled, reply("", error=RPC_ERROR)).passed
    assert check(call(""), cancelled, reply("", result={})).failed_rules == ("TASK-006",)


def page(key, names, cursor=None, next_cursor=None):
    items = [{"taskId": name, "status": "working"} for name in names]
    params = {} if cursor is None else {"cursor": cursor}
    body = {} if next_cursor is None else {"nextCursor": next_cursor}
    return call(key, "tasks/list", **params), reply(key, result={"tasks": items, **body})


@pytest.mark.parametrize("gap", [0, 1, 2, 5])
def test_duplicate_persists_through_intermediate_pages(gap):
    pages = list(page(1, ["t"], next_cursor="c0"))
    for n in range(gap):
        pages.extend(page(n + 2, [f"task{n}"], f"c{n}", f"c{n + 1}"))
    assert check(*pages, *page(gap + 2, ["t"], f"c{gap}")).failed_rules == ("TASK-008",)
    assert check(*pages, *page(gap + 2, ["new"], f"c{gap}")).passed


def test_interleaved_chains_and_fresh_list_can_rediscover_same_task():
    prefix = (*page(1, ["a"], next_cursor="A"), *page(2, ["b"], next_cursor="B"))
    assert check(*prefix, *page(3, ["a"], "B"), *page(4, ["b"], "A"), *page(5, ["a"])).passed
    assert check(*prefix, *page(3, ["b"], "B")).failed_rules == ("TASK-008",)


@pytest.mark.parametrize("field", ["ttl", "ttlMs"])
@pytest.mark.parametrize("granted", [True, False])
def test_null_ttl_has_no_expiration(field, granted):
    params = {field: None}
    prefix = creation(params, {field: 0}) if granted else creation(requested=params)
    assert check(*prefix, progress(1, at=10**100), status("completed", at=10**100)).passed


@pytest.mark.parametrize("field", ["ttl", "ttlMs"])
@pytest.mark.parametrize("bad", [False, True, -1, 1.0, "1", [], {}])
def test_invalid_ttl_on_request_and_grant(field, bad):
    assert check(*creation({field: bad})).failed_rules == ("TASK-001",)
    assert check(*creation({field: 20}, {field: bad})).failed_rules == ("TASK-001",)


@pytest.mark.parametrize("field", ["ttl", "ttlMs"])
@pytest.mark.parametrize("polled_ttl", [None, 10**10, 0])
def test_poll_never_resets_original_deadline(field, polled_ttl):
    prefix = (
        *creation({field: 5}, at=10),
        call(2, "tasks/get", taskId="t"),
        reply(2, at=14, result={"taskId": "t", "status": "working", field: polled_ttl}),
    )
    assert check(*prefix, progress(1, at=15)).passed
    assert check(*prefix, progress(1, at=16)).failed_rules == ("TASK-009",)


@pytest.mark.parametrize(("sender", "receiver"), DIRECTIONS)
@pytest.mark.parametrize("token", [*BAD_IDS, "", " "])
def test_invalid_declaration_is_reported_at_request(sender, receiver, token):
    prefix = start(1, 1, sender), start(2, token, sender)
    assert check(*prefix).failed_rules == ("TASK-010",)
    assert check(*prefix, progress(3, 1, receiver)).failed_rules == ("TASK-010",)


@pytest.mark.parametrize(("sender", "receiver"), DIRECTIONS)
@pytest.mark.parametrize("token", [0, "0", "token"])
def test_token_collision_never_replaces_live_owner(sender, receiver, token):
    prefix = (
        start(1, token, sender),
        progress(8, token, receiver),
        start(2, token, sender),
        reply(2, receiver, result={}),
    )
    assert check(*prefix, progress(8, token, receiver)).failed_rules == ("TASK-010",)
    assert check(*prefix, progress(7, token, receiver)).failed_rules == ("TASK-003", "TASK-010")
    assert check(
        *prefix, reply(1, receiver, result={}), progress(8, token, receiver)
    ).failed_rules == ("TASK-004", "TASK-010")


@pytest.mark.parametrize("field", ["observed_task_count", "observed_progress_events"])
@pytest.mark.parametrize("value", [True, False, -1, 1.5, "0"])
def test_rehashed_counter_still_requires_nonnegative_integer(field, value):
    report = check()
    body = report.model_dump(mode="json", exclude={"report_sha256"})
    body[field] = value
    forged = report.model_copy(update={field: value, "report_sha256": sha256_canonical(body)})
    assert not verify_tasks_conformance_report(forged)


@pytest.mark.parametrize(
    "change", ["passed", "all_pass", "wrong_rule", "duplicate", "unknown", "severity"]
)
def test_semantically_inconsistent_rehashed_report(change):
    body = check(progress(1)).model_dump(mode="json", exclude={"report_sha256"})
    failed = next(row for row in body["suite"]["findings"] if row["status"] == "fail")
    if change == "passed":
        body["passed"] = True
    elif change == "all_pass":
        failed["status"] = "pass"
    elif change == "wrong_rule":
        body["failed_rules"] = ["TASK-008"]
    elif change == "duplicate":
        body["failed_rules"] *= 2
    elif change == "unknown":
        failed["rule"] = "TASK-999"
    else:
        failed["severity"] = "advisory"
    altered = TasksConformanceReport.model_validate(
        {**body, "report_sha256": sha256_canonical(body)}
    )
    assert not verify_tasks_conformance_report(altered)


@pytest.mark.parametrize("rule", TASK_FAULTS)
def test_reference_fault_digest_rejects_edits(rule):
    report = check_tasks_conformance(reference_tasks_trace(rule), strict=True)
    assert report.failed_rules == (rule,) and verify_tasks_conformance_report(report)
    assert not verify_tasks_conformance_report(
        report.model_copy(update={"protocol_version": "changed"})
    )


@pytest.mark.parametrize(
    ("kind", "rule"),
    [
        ("method", "TASK-001"),
        ("state", "TASK-002"),
        ("value", "TASK-003"),
        ("related", "TASK-004"),
        ("cancel", "TASK-005"),
        ("outcome", "TASK-006"),
        ("lookup", "TASK-007"),
        ("cursor", "TASK-008"),
        ("expired", "TASK-009"),
        ("token", "TASK-010"),
    ],
)
def test_sensitive_fields_never_enter_findings(kind, rule):
    secret = "private-example-574"
    cases = {
        "method": (event(CLIENT, {"id": 1, "method": secret, "result": secret}),),
        "state": (status(secret),),
        "value": (start(), progress(secret)),
        "related": (
            status("failed", secret),
            start(),
            progress(1, _meta={RELATED: {"taskId": secret}}),
        ),
        "cancel": (notify("cancelled", {"requestId": secret}, CLIENT),),
        "outcome": (
            call(secret),
            notify("cancelled", {"requestId": secret}, CLIENT),
            reply(secret, result={"text": secret}),
        ),
        "lookup": (call(1, "tasks/get", taskId=secret), reply(1, result={"taskId": secret})),
        "cursor": (*page(1, [], next_cursor=secret), *page(2, [], secret, secret)),
        "expired": (*creation({"ttl": 0}), progress(1, at=1, message=secret)),
        "token": (start(1, secret), start(2, secret)),
    }
    report = check(*cases[kind])
    assert report.failed_rules == (rule,)
    assert secret not in canonical_json(report.suite)
