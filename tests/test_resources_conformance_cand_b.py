"""Black-box contracts for MCP resource and prompt traces."""

import base64
import json
from collections import UserDict
from typing import get_args

import pytest
from pydantic import TypeAdapter, ValidationError

from mcp_conformance_kit import CheckStatus, ConformanceFinding, SuiteResult, sha256_canonical
from mcp_conformance_kit.resources_conformance import (
    ResourceRuleCode,
    ResourcesConformanceReport,
    ResourcesTrace,
    ResourceTraceEvent,
    check_resources_conformance,
)

URI = "demo://library/entry"
CAPS = {"resources": {"subscribe": True, "listChanged": True}, "prompts": {"listChanged": True}}
ERROR = {"code": -32602, "message": "Request rejected"}
TEXT = {"type": "text", "text": "answer"}
RESOURCE = {"uri": URI, "name": "Entry"}
TEMPLATE = {"name": "Entry", "uriTemplate": "demo://library/{id}"}
PROMPT = {"name": "lookup", "arguments": [{"name": "id", "required": True}]}
UPDATED = "notifications/resources/updated"
RES_CHANGED = "notifications/resources/list_changed"
PROMPTS_CHANGED = "notifications/prompts/list_changed"


def trace(*events, caps=CAPS):
    return {"capabilities": caps, "events": list(events)}


def check(*events, caps=CAPS):
    return check_resources_conformance(trace(*events, caps=caps))


def failures(report):
    return [(row.rule, row.subject) for row in report.findings if row.status == CheckStatus.FAIL]


def statuses(report, rule, index):
    return [
        row.status
        for row in report.findings
        if row.rule == rule and row.subject == f"event[{index}]"
    ]


def page(method, items, **fields):
    key = {
        "resources/list": "resources",
        "resources/templates/list": "resourceTemplates",
        "prompts/list": "prompts",
    }[method]
    return {"method": method, "result": {key: items}, **fields}


def read(*items, uri=URI):
    return {"method": "resources/read", "params": {"uri": uri}, "result": {"contents": list(items)}}


def item(**fields):
    return {"uri": URI, **fields}


def subscription(method="resources/subscribe", uri=URI, error=False):
    reply = {"error": ERROR} if error else {"result": {}}
    return {"method": method, "params": {"uri": uri}, **reply}


def update(uri=URI):
    return {"method": UPDATED, "params": {"uri": uri}}


def get(*, params=None, block=TEXT, role="user"):
    return {
        "method": "prompts/get",
        "params": {"name": "lookup"} if params is None else params,
        "result": {"messages": [{"role": role, "content": block}]},
    }


def continue_at(event, token):
    return {**event, "params": {"cursor": token}}


def more(event, token):
    return {**event, "result": {**event["result"], "nextCursor": token}}


def compliant_events():
    return [
        page("resources/list", [RESOURCE]),
        page("resources/templates/list", [TEMPLATE]),
        read(item(text="")),
        subscription(),
        update(),
        subscription("resources/unsubscribe"),
        {"method": RES_CHANGED},
        page("prompts/list", [PROMPT]),
        get(params={"name": "lookup", "arguments": {"id": "1"}}),
        {"method": PROMPTS_CHANGED},
    ]


def test_whole_session_exercises_all_ten_rules():
    report = check(*compliant_events())
    codes = {f"RES-{n:03}" for n in range(1, 11)}
    assert set(get_args(ResourceRuleCode)) == codes == {row.rule for row in report.findings}
    assert all(row.status == CheckStatus.PASS for row in report.findings)
    assert report.failures == 0


def test_public_event_union_accepts_each_method():
    adapter = TypeAdapter(ResourceTraceEvent)
    for event in compliant_events():
        assert adapter.validate_python(event).method == event["method"]


def test_validated_trace_and_mapping_have_identical_report():
    raw = trace(*compliant_events())
    model = ResourcesTrace.model_validate(raw)
    assert isinstance(model.events, tuple)
    assert check_resources_conformance(model) == check_resources_conformance(UserDict(raw))


def test_unknown_method_rejected_by_trace_model():
    with pytest.raises(ValidationError):
        ResourcesTrace.model_validate(trace({"method": "resources/find", "result": {}}))


@pytest.mark.parametrize("event", [read(item(text="ok")), get(), subscription()])
def test_exchange_rejects_conflicting_replies(event):
    with pytest.raises(ValidationError):
        ResourcesTrace.model_validate(trace({**event, "error": ERROR}))


def test_error_and_explicit_null_result_are_still_two_reply_fields():
    event = {"method": "resources/read", "params": {"uri": URI}, "error": ERROR, "result": None}
    with pytest.raises(ValidationError):
        ResourcesTrace.model_validate(trace(event))


def test_null_result_is_a_malformed_payload_and_later_events_are_checked():
    event = {**read(), "result": None}
    assert failures(check(event, update())) == [("RES-005", "event[0]"), ("RES-008", "event[1]")]


def test_trace_wire_roundtrip_preserves_exclusive_reply_fields():
    rejected = {"method": "resources/read", "params": {"uri": URI}, "error": ERROR}
    model = ResourcesTrace.model_validate(trace(rejected, read(item(text=""))))
    wire = model.model_dump(mode="json")
    assert "result" not in wire["events"][0]
    assert "error" not in wire["events"][1]
    assert ResourcesTrace.model_validate(wire) == model


def test_model_accepts_protocol_error_without_result():
    event = {"method": "resources/read", "params": {"uri": URI}, "error": ERROR}
    report = check_resources_conformance(ResourcesTrace.model_validate(trace(event)))
    assert report.failures == 0


def test_report_document_uses_stable_suite_digest():
    report = check(*compliant_events())
    assert isinstance(report, ResourcesConformanceReport)
    assert isinstance(report, SuiteResult)
    assert all(isinstance(row, ConformanceFinding) for row in report.findings)
    wire = report.model_dump(mode="json")
    assert report.as_document() == {**wire, "failures": 0, "sha256": sha256_canonical(wire)}
    raw = json.loads(json.dumps(trace(*compliant_events()), sort_keys=True))
    assert report.as_document() == check_resources_conformance(raw).as_document()


def test_empty_trace_has_no_observations():
    report = check(caps={})
    assert report.findings == ()
    assert report.as_document()["failures"] == 0


def test_failures_do_not_short_circuit_or_reorder_later_events():
    events = [page("resources/list", [None]), get(block={}), read(), update()]
    report = check(*events, caps={})
    assert report.failures == len(failures(report))
    for i, expected in enumerate(["RES-002", "RES-010", "RES-005", "RES-008"]):
        assert (expected, f"event[{i}]") in failures(report)
        assert ("RES-001", f"event[{i}]") in failures(report)
    subjects = [row.subject for row in report.findings]
    assert subjects == sorted(subjects)


@pytest.mark.parametrize("event", compliant_events(), ids=lambda e: e["method"])
def test_each_method_checks_capability(event):
    assert ("RES-001", "event[0]") in failures(check(event, caps={}))


@pytest.mark.parametrize("cap", [False, True, None, [], "yes"])
def test_resource_capability_must_be_an_object(cap):
    assert ("RES-001", "event[0]") in failures(check(read(item(text="x")), caps={"resources": cap}))


@pytest.mark.parametrize("flag", [False, 1, "true", None])
@pytest.mark.parametrize("event", [subscription(), subscription("resources/unsubscribe"), update()])
def test_subscription_capability_requires_boolean_true(flag, event):
    report = check(event, caps={"resources": {"subscribe": flag}})
    assert ("RES-001", "event[0]") in failures(report)


@pytest.mark.parametrize(
    ("method", "group"), [(RES_CHANGED, "resources"), (PROMPTS_CHANGED, "prompts")]
)
def test_list_changed_requires_its_own_flag(method, group):
    assert failures(check({"method": method}, caps={group: {"subscribe": True}})) == [
        ("RES-001", "event[0]")
    ]


def test_base_declarations_enable_reads_and_prompt_get():
    assert check(read(item(text="")), get(), caps={"resources": {}, "prompts": {}}).failures == 0


@pytest.mark.parametrize("items", [None, {}, "entry", [False], [{}]])
def test_resource_list_requires_array_of_descriptors(items):
    assert ("RES-002", "event[0]") in failures(check(page("resources/list", items)))


def test_empty_resource_list_allowed():
    assert check(page("resources/list", [])).failures == 0


@pytest.mark.parametrize("name", ["", " \t", 1, None])
def test_resource_name_must_have_text(name):
    event = page("resources/list", [{**RESOURCE, "name": name}])
    assert ("RES-002", "event[0]") in failures(check(event))


@pytest.mark.parametrize("uri", ["", "path/to/item", "demo://lib/../x", "DaTa:text/plain,x", None])
def test_resource_list_requires_safe_absolute_uri(uri):
    event = page("resources/list", [{**RESOURCE, "uri": uri}])
    assert ("RES-002", "event[0]") in failures(check(event))


def test_resource_page_rejects_repeated_uri_under_another_name():
    event = page("resources/list", [RESOURCE, {**RESOURCE, "name": "Other"}])
    assert ("RES-002", "event[0]") in failures(check(event))


@pytest.mark.parametrize("size", [True, False, -1, 1.5, "0", None])
def test_resource_size_is_a_strict_nonnegative_integer(size):
    event = page("resources/list", [{**RESOURCE, "size": size}])
    assert ("RES-002", "event[0]") in failures(check(event))


@pytest.mark.parametrize("size", [0, 1, 2**56 + 1])
def test_valid_resource_sizes(size):
    assert check(page("resources/list", [{**RESOURCE, "size": size}])).failures == 0


@pytest.mark.parametrize("token", ["", "   ", 0, False, [], None])
def test_present_next_cursor_must_be_nonblank_string(token):
    event = more(page("resources/list", []), token)
    assert ("RES-003", "event[0]") in failures(check(event))


def test_cursor_self_loop():
    first = more(page("resources/list", []), "page-2")
    report = check(first, continue_at(first, "page-2"))
    assert failures(report) == [("RES-003", "event[1]")]


def test_cursor_cycle_back_to_earlier_page():
    empty = page("prompts/list", [])
    report = check(
        more(empty, "b"), more(continue_at(empty, "b"), "c"), more(continue_at(empty, "c"), "b")
    )
    assert failures(report) == [("RES-003", "event[2]")]


@pytest.mark.parametrize(
    ("method", "entry"),
    [
        ("resources/list", RESOURCE),
        ("resources/templates/list", TEMPLATE),
        ("prompts/list", PROMPT),
    ],
)
def test_cross_page_duplicate_on_nonadjacent_pages(method, entry):
    first = page(method, [entry])
    middle = page(method, [])
    report = check(more(first, "b"), more(continue_at(middle, "b"), "c"), continue_at(first, "c"))
    assert ("RES-003", "event[2]") in failures(report)


def test_page_tokens_are_independent_across_interleaved_methods():
    events = [page("resources/list", [RESOURCE]), page("prompts/list", [PROMPT])]
    report = check(
        *(more(event, "page-2") for event in events),
        continue_at(page("resources/list", []), "page-2"),
        continue_at(page("prompts/list", []), "page-2"),
    )
    assert report.failures == 0


def test_list_change_then_fresh_request_starts_new_cursor_sequence():
    start = more(page("resources/list", [RESOURCE]), "page-2")
    report = check(
        start, {"method": RES_CHANGED}, start, continue_at(page("resources/list", []), "page-2")
    )
    assert report.failures == 0


def test_fresh_request_can_repeat_a_completed_listing():
    start = more(page("resources/list", [RESOURCE]), "p")
    end = continue_at(page("resources/list", []), "p")
    assert check(start, end, start, end).failures == 0


def test_unrelated_notification_does_not_reset_prompt_cursor_history():
    start = more(page("prompts/list", [PROMPT]), "p")
    end = continue_at(page("prompts/list", [PROMPT]), "p")
    assert ("RES-003", "event[2]") in failures(check(start, {"method": RES_CHANGED}, end))


@pytest.mark.parametrize("op", ["", "+", "#", ".", "/", ";", "?", "&"])
def test_template_accepts_each_variable_operator(op):
    template = {**TEMPLATE, "uriTemplate": "demo://lib/root{" + op + "one*,two_3:1234}"}
    assert check(page("resources/templates/list", [template])).failures == 0


@pytest.mark.parametrize(
    "expression",
    ["{}", "{", "x}", "{{x}}", "{a-b}", "{a,}", "{,a}", "{=x}", "{x:}", "{x:12345}", "{x*:1}"],
)
def test_template_rejects_malformed_expressions(expression):
    template = {**TEMPLATE, "uriTemplate": "demo://lib/" + expression}
    assert ("RES-004", "event[0]") in failures(check(page("resources/templates/list", [template])))


@pytest.mark.parametrize(
    "pattern",
    ["/lib/{x}", "1bad:///{x}", "demo://lib/../{x}", "demo://lib/%2e%2e/{x}", "demo://lib/\x00{x}"],
)
def test_template_requires_safe_absolute_literal_portion(pattern):
    event = page("resources/templates/list", [{**TEMPLATE, "uriTemplate": pattern}])
    assert ("RES-004", "event[0]") in failures(check(event))


def test_template_collection_must_be_present():
    event = {"method": "resources/templates/list", "result": {"resources": []}}
    assert ("RES-004", "event[0]") in failures(check(event))


@pytest.mark.parametrize("contents", [[], None, {}, "text", [None]])
def test_successful_read_requires_nonempty_contents_array(contents):
    event = {**read(), "result": {"contents": contents}}
    assert ("RES-005", "event[0]") in failures(check(event))


def test_read_checks_every_item_even_after_valid_text():
    assert ("RES-005", "event[0]") in failures(check(read(item(text="ok"), item())))


@pytest.mark.parametrize("blob", ["", " ", "Z g==", "Zg==\n", "not-valid-b64!!!", "Zg", 42, None])
def test_blob_must_be_nonempty_strict_base64(blob):
    assert ("RES-005", "event[0]") in failures(check(read(item(blob=blob))))


@pytest.mark.parametrize(
    "fields",
    [
        {"text": "", "blob": "Zg=="},
        {"text": "ok", "blob": None},
        {"text": None, "blob": "Zg=="},
        {},
        {"text": 1},
    ],
)
def test_read_content_payload_exclusivity_uses_key_presence(fields):
    assert ("RES-005", "event[0]") in failures(check(read(item(**fields))))


def test_read_accepts_empty_text_and_padded_or_unpadded_complete_base64():
    assert (
        check(read(item(text=""), item(blob="Zg=="), item(blob="Zm8="), item(blob="Zm9v"))).failures
        == 0
    )


@pytest.mark.parametrize("uri", [None, "", "relative", "demo://lib/%2e%2e/x", "javascript:example"])
def test_resource_contents_have_their_own_valid_uri(uri):
    assert ("RES-005", "event[0]") in failures(check(read({"uri": uri, "text": "ok"})))


UNSAFE_URIS = [
    "demo://lib/../item",
    "demo://lib/%2e%2e/item",
    "demo://lib/%2E./item",
    "demo://lib/.%2e/item",
    "demo://lib/%252e%252e/item",
    "demo://lib/%252E./item",
    "demo://lib/folder%5citem",
    "demo://lib/folder\\item",
    "demo://lib/item\x00",
    "demo://lib/%00",
    "JaVaScRiPt:void(0)",
    "data:text/plain;base64,WA==",
]


@pytest.mark.parametrize("uri", UNSAFE_URIS)
def test_unsafe_read_success_fails_even_with_benign_returned_uri(uri):
    assert ("RES-006", "event[0]") in failures(check(read(item(text=""), uri=uri)))


@pytest.mark.parametrize("uri", UNSAFE_URIS)
def test_unsafe_read_rejected_by_server_passes(uri):
    event = {"method": "resources/read", "params": {"uri": uri}, "error": ERROR}
    assert check(event).failures == 0


@pytest.mark.parametrize(
    "uri",
    [
        "urn:example:entry",
        "demo://lib/my%20entry",
        "demo://lib/v1.2/data.txt?q=1",
        "https://example.org/file",
    ],
)
def test_safe_read_uri_forms(uri):
    assert check(read({"uri": uri, "text": ""}, uri=uri)).failures == 0


def test_unsolicited_update_fails():
    assert failures(check(update())) == [("RES-008", "event[0]")]


def test_successful_unknown_unsubscribe_fails():
    assert failures(check(subscription("resources/unsubscribe"))) == [("RES-007", "event[0]")]


def test_rejected_unknown_unsubscribe_is_allowed():
    assert check(subscription("resources/unsubscribe", error=True)).failures == 0


def test_subscribe_unsubscribe_stale_update_then_resubscribe():
    report = check(
        subscription(),
        update(),
        subscription("resources/unsubscribe"),
        update(),
        subscription(),
        update(),
    )
    assert failures(report) == [("RES-008", "event[3]")]
    assert CheckStatus.PASS in statuses(report, "RES-008", 1)
    assert CheckStatus.PASS in statuses(report, "RES-008", 5)


def test_rejected_subscribe_does_not_activate_uri():
    assert failures(check(subscription(error=True), update())) == [("RES-008", "event[1]")]


def test_rejected_unsubscribe_leaves_subscription_active():
    report = check(subscription(), subscription("resources/unsubscribe", error=True), update())
    assert report.failures == 0


def test_unsubscribe_removes_only_the_named_uri():
    other = URI + "/other"
    report = check(
        subscription(),
        subscription(uri=other),
        subscription("resources/unsubscribe"),
        update(other),
        update(),
    )
    assert failures(report) == [("RES-008", "event[4]")]


def test_subscriptions_are_local_to_one_trace():
    assert check(subscription(), update()).failures == 0
    assert failures(check(update())) == [("RES-008", "event[0]")]


@pytest.mark.parametrize(
    "prompts", [None, {}, [None], [{"name": ""}], [{"name": "  "}], [{"name": 1}], [PROMPT, PROMPT]]
)
def test_prompt_list_requires_distinct_named_prompts(prompts):
    assert ("RES-009", "event[0]") in failures(check(page("prompts/list", prompts)))


@pytest.mark.parametrize(
    "args", [None, {}, [None], [{}], [{"name": " "}], [{"name": "id"}, {"name": "id"}]]
)
def test_prompt_argument_list_requires_distinct_named_arguments(args):
    event = page("prompts/list", [{**PROMPT, "arguments": args}])
    assert ("RES-009", "event[0]") in failures(check(event))


@pytest.mark.parametrize("required", [1, 0, "true", None])
def test_prompt_required_is_strict_boolean(required):
    event = page(
        "prompts/list", [{"name": "lookup", "arguments": [{"name": "id", "required": required}]}]
    )
    assert ("RES-009", "event[0]") in failures(check(event))


def test_optional_and_absent_arguments_are_valid():
    entries = [
        {"name": "a"},
        {"name": "b", "arguments": []},
        {"name": "c", "arguments": [{"name": "id", "required": False}, {"name": "style"}]},
    ]
    assert check(page("prompts/list", entries), get(params={"name": "c"})).failures == 0


@pytest.mark.parametrize("params", [{}, {"name": ""}, {"name": "  "}, {"name": 4}])
def test_get_requires_nonempty_prompt_name(params):
    assert ("RES-010", "event[0]") in failures(check(get(params=params)))


@pytest.mark.parametrize("args", [None, [], "x", {"id": 123}, {"id": False}])
def test_get_arguments_must_map_strings_to_strings(args):
    assert ("RES-010", "event[0]") in failures(
        check(get(params={"name": "lookup", "arguments": args}))
    )


def test_get_cannot_succeed_without_all_required_arguments():
    prompt = {**PROMPT, "arguments": [*PROMPT["arguments"], {"name": "key", "required": True}]}
    report = check(
        page("prompts/list", [prompt]), get(params={"name": "lookup", "arguments": {"key": "k"}})
    )
    assert failures(report) == [("RES-010", "event[1]")]


def test_get_may_reject_missing_required_argument():
    rejected = {"method": "prompts/get", "params": {"name": "lookup"}, "error": ERROR}
    assert check(page("prompts/list", [PROMPT]), rejected).failures == 0


def test_required_arguments_remembered_across_prompt_pages():
    first = more(page("prompts/list", [PROMPT]), "next")
    second = continue_at(page("prompts/list", [{"name": "other"}]), "next")
    report = check(first, second, get(params={"name": "other"}), get())
    assert failures(report) == [("RES-010", "event[3]")]


def test_empty_string_supplies_declared_argument():
    supplied = get(params={"name": "lookup", "arguments": {"id": ""}})
    assert check(page("prompts/list", [PROMPT]), supplied).failures == 0


@pytest.mark.parametrize("messages", [[], None, {}, [None], [{"role": "user"}]])
def test_get_success_requires_nonempty_message_array(messages):
    assert ("RES-010", "event[0]") in failures(check({**get(), "result": {"messages": messages}}))


@pytest.mark.parametrize("role", ["tool", "system", "", 1, None])
def test_get_disallows_unrecognized_message_role(role):
    assert ("RES-010", "event[0]") in failures(check(get(role=role)))


@pytest.mark.parametrize("role", ["assistant", "user"])
@pytest.mark.parametrize(
    "block",
    [
        TEXT,
        {"type": "image", "data": "eA==", "mimeType": "image/png"},
        {"type": "audio", "data": "eA==", "mimeType": "audio/wav"},
    ],
)
def test_valid_prompt_text_image_and_audio(role, block):
    assert check(get(role=role, block=block)).failures == 0


@pytest.mark.parametrize(
    "block",
    [
        None,
        {},
        {"type": "text", "text": False},
        {"type": "image", "data": "YQ=="},
        {"type": "audio", "mimeType": "audio/wav", "data": "!!"},
        {"type": "link", "uri": URI},
    ],
)
def test_invalid_typed_prompt_content(block):
    assert ("RES-010", "event[0]") in failures(check(get(block=block)))


@pytest.mark.parametrize("fields", [{"text": ""}, {"blob": "YWJj"}])
def test_prompt_accepts_embedded_resource(fields):
    assert check(get(block={"type": "resource", "resource": item(**fields)})).failures == 0


@pytest.mark.parametrize(
    "resource",
    [
        None,
        item(),
        item(text="", blob="eA=="),
        item(blob=""),
        item(blob="!!"),
        {"text": "ok"},
        {"uri": "demo://lib/../x", "text": "ok"},
    ],
)
def test_embedded_resource_obeys_read_content_contract(resource):
    assert ("RES-010", "event[0]") in failures(
        check(get(block={"type": "resource", "resource": resource}))
    )


def test_one_invalid_message_invalidates_mixed_reply():
    good = get()["result"]["messages"]
    event = {**get(), "result": {"messages": [*good, {"role": "system", "content": TEXT}]}}
    assert ("RES-010", "event[0]") in failures(check(event))


def test_report_never_serializes_observed_secrets():
    canary = "opaque-canary-60491"
    encoded = base64.b64encode(canary.encode()).decode()
    uri = URI + "?access_token=" + canary
    content = {"uri": uri, "text": canary, "blob": encoded}
    report = check(
        read(content, uri=uri),
        get(block={"type": "resource", "resource": content}),
        update(uri),
        {"method": "resources/read", "params": {"uri": uri}, "error": {**ERROR, "message": canary}},
    )
    assert report.failures >= 3
    document = json.dumps(report.as_document())
    assert all(secret not in document for secret in (canary, encoded, uri))
    assert all(row.subject in {f"event[{i}]" for i in range(4)} for row in report.findings)
