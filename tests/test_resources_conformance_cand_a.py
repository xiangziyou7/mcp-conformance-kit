"""Black-box tests for the resources and prompts trace contract."""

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

CAPS = {"resources": {"subscribe": True, "listChanged": True}, "prompts": {"listChanged": True}}
URI = "catalog:item"
TEMPLATE = "catalog:{item}"
ERROR = {"code": -32602, "message": "Request rejected"}
RULES = {f"RES-{n:03}" for n in range(1, 11)}
LIST_FIELDS = {
    "resources/list": "resources",
    "resources/templates/list": "resourceTemplates",
    "prompts/list": "prompts",
}
METHODS = [
    *LIST_FIELDS,
    "resources/read",
    "resources/subscribe",
    "resources/unsubscribe",
    "prompts/get",
    "notifications/resources/updated",
    "notifications/resources/list_changed",
    "notifications/prompts/list_changed",
]
MISSING = object()


def report(*events, caps=CAPS):
    return check_resources_conformance({"capabilities": caps, "events": events})


def failures(result, code):
    return [row.subject for row in result.findings if row.rule == code and row.status == "fail"]


def page(method, items, *, cursor=MISSING, following=MISSING):
    result = {LIST_FIELDS[method]: items}
    if following is not MISSING:
        result["nextCursor"] = following
    event = {"method": method, "result": result}
    if cursor is not MISSING:
        event["params"] = {"cursor": cursor}
    return event


def resource(**fields):
    return {"name": "Item", "uri": URI, **fields}


def template(value=TEMPLATE):
    return {"name": "Template", "uriTemplate": value}


def read(*items, uri=URI):
    return {"method": "resources/read", "params": {"uri": uri}, "result": {"contents": list(items)}}


def subscription(action, uri=URI):
    return {"method": "resources/" + action, "params": {"uri": uri}, "result": {}}


def update(uri=URI):
    return {"method": "notifications/resources/updated", "params": {"uri": uri}}


def reject(event):
    return {**{k: v for k, v in event.items() if k != "result"}, "error": ERROR}


def prompt(**fields):
    return {"name": "summarize", **fields}


def declared_prompt():
    return page(
        "prompts/list",
        [
            prompt(
                arguments=[
                    {"name": "topic", "required": True},
                    {"name": "detail", "required": False},
                ]
            )
        ],
    )


def message(block=None):
    return {
        "role": "user",
        "content": {"type": "text", "text": "Summary"} if block is None else block,
    }


def get_prompt(*, arguments=MISSING, messages=MISSING):
    params = {"name": "summarize"}
    if arguments is not MISSING:
        params["arguments"] = arguments
    return {
        "method": "prompts/get",
        "params": params,
        "result": {"messages": [message()] if messages is MISSING else messages},
    }


def test_clean_session_exercises_all_rules():
    observed = report(
        page("resources/list", [resource(size=0)], following="next"),
        page("resources/list", [resource(uri="urn:item:2")], cursor="next"),
        page("resources/templates/list", [template()]),
        read({"uri": URI, "text": ""}, {"uri": "urn:related", "blob": "AA=="}),
        subscription("subscribe"),
        update(),
        subscription("unsubscribe"),
        {"method": "notifications/resources/list_changed"},
        declared_prompt(),
        get_prompt(arguments={"topic": "weather"}),
        {"method": "notifications/prompts/list_changed"},
    )
    assert observed.failures == 0
    assert {row.rule for row in observed.findings if row.status == CheckStatus.PASS} == RULES


def test_public_rule_codes():
    assert set(get_args(ResourceRuleCode)) == RULES


@pytest.mark.parametrize("method", METHODS)
def test_event_union_discriminator(method):
    event = TypeAdapter(ResourceTraceEvent).validate_python({"method": method})
    assert event.method == method
    assert event.params is None


def test_trace_accepts_mapping_and_prevalidated_model():
    raw = UserDict({"capabilities": CAPS, "events": [declared_prompt(), get_prompt()]})
    trace = ResourcesTrace.model_validate(raw)
    assert isinstance(trace.events, tuple)
    assert check_resources_conformance(raw) == check_resources_conformance(trace)


@pytest.mark.parametrize("method", [m for m in METHODS if not m.startswith("notifications/")])
def test_exchange_rejects_simultaneous_result_and_error(method):
    with pytest.raises(ValidationError):
        report({"method": method, "result": {}, "error": ERROR})


@pytest.mark.parametrize("extra", [{"result": {}}, {"error": ERROR}])
def test_notifications_reject_reply_fields(extra):
    with pytest.raises(ValidationError):
        report({**update(), **extra})


@pytest.mark.parametrize(
    "event",
    [
        {"method": "tools/list"},
        {"method": "resources/read", "error": {"code": True, "message": "x"}},
        {"method": "resources/read", "error": {"message": "x"}},
    ],
)
def test_invalid_envelopes(event):
    with pytest.raises(ValidationError):
        report(event)


@pytest.mark.parametrize("method", METHODS)
def test_absent_capability_rejects_observed_success(method):
    event = (
        {"method": method}
        if method.startswith("notifications/")
        else {"method": method, "result": {}}
    )
    assert failures(report(event, caps={}), "RES-001")


@pytest.mark.parametrize("value", [False, None, 0, ""])  # MCP allows {}, protocol_checks.py:37
def test_falsy_resources_capability(value):
    assert failures(report(page("resources/list", []), caps={"resources": value}), "RES-001")


@pytest.mark.parametrize("method", [m for m in METHODS if not m.startswith("notifications/")])
def test_unadvertised_method_may_return_error(method):
    assert not failures(report({"method": method, "error": ERROR}, caps={}), "RES-001")


@pytest.mark.parametrize(
    "feature,value",
    [
        ("subscribe", False),
        ("subscribe", 1),
        ("subscribe", "true"),
        ("listChanged", False),
        ("listChanged", 1),
        ("listChanged", None),
    ],
)
def test_resource_feature_flags_must_be_true(feature, value):
    events = (
        [subscription("subscribe"), subscription("unsubscribe"), update()]
        if feature == "subscribe"
        else [{"method": "notifications/resources/list_changed"}]
    )
    seen = failures(report(*events, caps={"resources": {feature: value}}), "RES-001")
    assert set(seen) == {f"event[{i}]" for i in range(len(events))}


def test_prompt_change_uses_prompt_capability():
    caps = {"resources": {"listChanged": True}, "prompts": {"listChanged": False}}
    assert failures(report({"method": "notifications/prompts/list_changed"}, caps=caps), "RES-001")


@pytest.mark.parametrize("method", LIST_FIELDS)
def test_advertised_base_capability_needs_no_enabled_feature(method):
    assert (
        report(page(method, []), caps={method.split("/")[0]: {"listChanged": False}}).failures == 0
    )


@pytest.mark.parametrize("result", [None, [], {}, {"resources": None}, {"resources": {}}])
def test_resource_page_requires_array(result):
    assert failures(report({"method": "resources/list", "result": result}), "RES-002")


@pytest.mark.parametrize(
    "item",
    [None, [], {}, resource(uri=None), resource(uri=" "), resource(name="\t"), resource(name=1)],
)
def test_resource_metadata_requires_uri_and_name(item):
    assert failures(report(page("resources/list", [resource(), item])), "RES-002")


@pytest.mark.parametrize(
    "uri", ["relative", "1bad:item", "urn:a/../b", "pkg:abc\n", "pkg:\x00item"]
)
def test_resource_uri_integrity(uri):
    assert failures(report(page("resources/list", [resource(uri=uri)])), "RES-002")


def test_duplicate_uri_in_one_page():
    assert failures(report(page("resources/list", [resource(), resource(name="Alias")])), "RES-002")


@pytest.mark.parametrize("size", [True, False, -1, 0.0, "1", None])
def test_resource_size_is_strict_nonnegative_integer(size):
    assert failures(report(page("resources/list", [resource(size=size)])), "RES-002")


@pytest.mark.parametrize("uri", ["x:item", "A+v1.2-x:record", "urn:a..b"])
def test_valid_resource_metadata(uri):
    assert (
        report(page("resources/list", [resource(size=0), resource(uri=uri, size=2)])).failures == 0
    )


@pytest.mark.parametrize("following", ["", "  ", False, 3, [], {}])
def test_invalid_next_cursor(following):
    assert failures(report(page("resources/list", [], following=following)), "RES-003")


@pytest.mark.parametrize("following", [MISSING])  # MCP PaginatedResult, protocol_checks.py
def test_terminal_cursor(following):
    assert report(page("resources/list", [], following=following)).failures == 0


@pytest.mark.parametrize("method", LIST_FIELDS)
def test_pagination_cycle(method):
    events = [
        page(method, [], following="c1"),
        page(method, [], cursor="c1", following="c2"),
        page(method, [], cursor="c2", following="c1"),
    ]
    assert "event[2]" in failures(report(*events), "RES-003")


@pytest.mark.parametrize("method", LIST_FIELDS)
def test_self_loop_even_if_trace_starts_mid_chain(method):
    assert failures(report(page(method, [], cursor="c1", following="c1")), "RES-003")


@pytest.mark.parametrize(
    "method,first,last",
    [
        ("resources/list", resource(), resource(name="Alias")),
        ("resources/templates/list", template(), {**template(), "name": "Alias"}),
        ("prompts/list", prompt(), prompt(description="New description")),
    ],
)
def test_identity_repeated_on_nonadjacent_pages(method, first, last):
    events = [
        page(method, [first], following="c1"),
        page(method, [], cursor="c1", following="c2"),
        page(method, [last], cursor="c2"),
    ]
    assert "event[2]" in failures(report(*events), "RES-003")


def test_methods_have_separate_cursor_chains():
    events = [
        page("resources/list", [resource()], following="cursor"),
        page("prompts/list", [prompt(name=URI)], following="cursor"),
        page("resources/templates/list", [template(URI)], following="cursor"),
        *(page(method, [], cursor="cursor") for method in LIST_FIELDS),
    ]
    assert report(*events).failures == 0


def test_new_chain_can_list_same_resource_and_issue_same_cursor():
    first = page("resources/list", [resource()], following="c1")
    last = page("resources/list", [], cursor="c1")
    assert report(first, last, first, last).failures == 0


def test_failed_page_does_not_end_cursor_history():
    first = page("resources/list", [resource()], following="c1")
    last = page("resources/list", [resource()], cursor="c1")
    assert "event[2]" in failures(report(first, reject(last), last), "RES-003")


@pytest.mark.parametrize(
    "value",
    [
        "file:///{+path}",
        "api://v1/items/{id}{?limit,offset}",
        "api:{#fragment}",
        "api:{.ext}",
        "api:{/a*,b:3}",
        "api:{;name}",
        "api:{&a_B,ID2}",
        "urn:static",
    ],
)
def test_valid_template_expressions(value):
    assert report(page("resources/templates/list", [template(value)])).failures == 0


@pytest.mark.parametrize(
    "value",
    [
        "file:///{unclosed",
        "file:///{}",
        "file:///{bad var}",
        "file:///a/../{id}",
        "api:{?}",
        "api:{x,}",
        "api:{{id}}",
        "api:x}",
        "api:{x:}",
        "api:{a*b}",
        "api:{x:-1}",
        "api:{x++}",
        "api:{?x,/y}",
        "/{id}",
        "api:\x7f{id}",
    ],
)
def test_invalid_template_expressions(value):
    assert failures(report(page("resources/templates/list", [template(value)])), "RES-004")


@pytest.mark.parametrize(
    "items", [None, {}, [None], [{}], [{"uriTemplate": TEMPLATE, "name": " "}]]
)
def test_template_listing_shape(items):
    assert failures(report(page("resources/templates/list", items)), "RES-004")


@pytest.mark.parametrize("params", [None, [], {}, {"uri": " "}, {"uri": "relative"}, {"uri": []}])
def test_read_checks_request_even_on_error(params):
    assert failures(
        report({"method": "resources/read", "params": params, "error": ERROR}), "RES-005"
    )


@pytest.mark.parametrize("result", [None, [], {}, {"contents": []}, {"contents": {}}])
def test_successful_read_requires_nonempty_contents(result):
    assert failures(report({**read(), "result": result}), "RES-005")


@pytest.mark.parametrize(
    "item",
    [
        None,
        {"text": ""},
        {"uri": "relative", "text": "x"},
        {"uri": URI},
        {"uri": URI, "text": "x", "blob": "AQ=="},
        {"uri": URI, "text": 7},
        {"uri": URI, "text": "x", "blob": None},
    ],
)
def test_read_content_item_contract(item):
    assert failures(report(read({"uri": URI, "text": "ok"}, item)), "RES-005")


@pytest.mark.parametrize("blob", ["", "@@@@", "QQ", "QQ==\n", "é", 0, None])
def test_read_rejects_invalid_base64_blob(blob):
    assert failures(report(read({"uri": URI, "blob": blob})), "RES-005")


def test_read_accepts_empty_text_and_nonempty_base64():
    assert (
        report(read({"uri": URI, "text": ""}, {"uri": "urn:item:2", "blob": "/w=="})).failures == 0
    )


UNSAFE_READS = [
    "pkg:/a/../b",
    "pkg:/a/%2e%2e/b",
    "pkg:/a/%2E%2e/b",
    "pkg:a\\b",
    "pkg:\x00b",
    "javascript:void(0)",
    "DaTa:text/plain,item",
]


@pytest.mark.parametrize("uri", UNSAFE_READS)
def test_unsafe_read_must_not_succeed(uri):
    assert failures(report(read({"uri": URI, "text": ""}, uri=uri)), "RES-006")


@pytest.mark.parametrize("uri", UNSAFE_READS)
def test_server_can_reject_unsafe_read(uri):
    assert not failures(report(reject(read(uri=uri))), "RES-006")


def test_dots_inside_filename_are_safe():
    assert report(read({"uri": URI, "text": ""}, uri="urn:archive/report..txt")).failures == 0


@pytest.mark.parametrize("action", ["subscribe", "unsubscribe"])
@pytest.mark.parametrize("uri", ["", " \t", None, [], "relative", "pkg:/../b"])
def test_subscription_requires_valid_uri(action, uri):
    assert failures(report(subscription(action, uri)), "RES-007")


def test_unsubscribe_requires_active_uri():
    assert failures(report(subscription("unsubscribe")), "RES-007")


def test_repeated_unsubscribe_fails():
    events = [subscription("subscribe"), subscription("unsubscribe"), subscription("unsubscribe")]
    assert "event[2]" in failures(report(*events), "RES-007")


def test_rejected_unsubscribe_preserves_subscription():
    assert (
        report(subscription("subscribe"), reject(subscription("unsubscribe")), update()).failures
        == 0
    )


def test_rejected_unknown_unsubscribe():
    assert report(reject(subscription("unsubscribe"))).failures == 0


def test_failed_subscribe_does_not_enable_updates():
    assert failures(report(reject(subscription("subscribe")), update()), "RES-008")


@pytest.mark.parametrize("params", [None, {}, {"uri": ""}, {"uri": ["x"]}, {"uri": "urn:other"}])
def test_update_must_identify_active_uri(params):
    assert failures(report(subscription("subscribe"), {**update(), "params": params}), "RES-008")


def test_update_after_unsubscribe():
    observed = report(subscription("subscribe"), update(), subscription("unsubscribe"), update())
    assert set(failures(observed, "RES-008")) == {"event[3]"}


def test_resubscribe_reenables_updates():
    assert (
        report(
            subscription("subscribe"),
            subscription("unsubscribe"),
            subscription("subscribe"),
            update(),
        ).failures
        == 0
    )


def test_unsubscribe_affects_only_its_uri():
    assert (
        report(
            subscription("subscribe"),
            subscription("subscribe", "urn:other"),
            subscription("unsubscribe", "urn:other"),
            update(),
        ).failures
        == 0
    )


@pytest.mark.parametrize("items", [{}, None, ["x"], [{}], [prompt(name=" ")], [prompt(), prompt()]])
def test_invalid_prompt_listing(items):
    assert failures(report(page("prompts/list", items)), "RES-009")


@pytest.mark.parametrize(
    "arguments",
    [
        None,
        {},
        [None],
        [{}],
        [{"name": ""}],
        [{"name": "a"}, {"name": "a", "required": True}],
        [{"name": "a", "required": 0}],
        [{"name": "a", "required": "true"}],
    ],
)
def test_prompt_argument_schema(arguments):
    assert failures(report(page("prompts/list", [prompt(arguments=arguments)])), "RES-009")


def test_same_argument_name_allowed_on_distinct_prompts():
    args = [{"name": "label", "required": False}]
    assert (
        report(
            page("prompts/list", [prompt(arguments=args), prompt(name="other", arguments=args)])
        ).failures
        == 0
    )


@pytest.mark.parametrize("params", [None, [], {}, {"name": " "}, {"name": []}])
def test_get_prompt_requires_name(params):
    assert failures(report({**get_prompt(), "params": params}), "RES-010")


@pytest.mark.parametrize("arguments", [None, [], {1: "v"}, {"a": 1}, {"a": True}, {"a": {}}])
def test_get_prompt_requires_string_argument_mapping(arguments):
    assert failures(report(get_prompt(arguments=arguments)), "RES-010")


def test_missing_required_argument_on_success():
    assert failures(report(declared_prompt(), get_prompt(arguments={"detail": ""})), "RES-010")


def test_missing_required_argument_on_error():
    assert report(declared_prompt(), reject(get_prompt())).failures == 0


def test_only_previously_declared_requirements_apply():
    assert (
        report(get_prompt(), declared_prompt(), get_prompt(arguments={"topic": ""})).failures == 0
    )


def test_paginated_prompt_declarations_accumulate():
    first = {**declared_prompt(), "result": {**declared_prompt()["result"], "nextCursor": "c1"}}
    observed = report(
        first, page("prompts/list", [prompt(name="other")], cursor="c1"), get_prompt()
    )
    assert "event[2]" in failures(observed, "RES-010")


@pytest.mark.parametrize(
    "messages",
    [None, [], {}, [None], [{}], [{"role": "system", "content": {"type": "text", "text": ""}}]],
)
def test_successful_get_requires_valid_messages(messages):
    assert failures(report(get_prompt(messages=messages)), "RES-010")


@pytest.mark.parametrize(
    "block",
    [
        {},
        {"type": "unknown"},
        {"type": "text", "text": None},
        {"type": "image", "data": "AA=="},
        {"type": "audio", "mimeType": "audio/wav", "data": "!!!"},
        {"type": "resource", "resource": {"uri": "relative", "text": "hello"}},
        {"type": "resource", "resource": {"uri": URI, "blob": ""}},
        {"type": "resource", "resource": {"uri": URI, "text": "x", "blob": "eA=="}},
        {"type": "resource", "resource": {"uri": URI}},
    ],
)
def test_get_rejects_malformed_content(block):
    assert failures(report(get_prompt(messages=[message(), message(block)])), "RES-010")


@pytest.mark.parametrize(
    "block",
    [
        {"type": "text", "text": ""},
        {"type": "image", "mimeType": "image/png", "data": "AA=="},
        {"type": "audio", "mimeType": "audio/wav", "data": "YQ=="},
        {"type": "resource", "resource": {"uri": URI, "text": ""}},
        {"type": "resource", "resource": {"uri": URI, "blob": "AA=="}},
    ],
)
def test_get_accepts_supported_message_content(block):
    assert (
        report(
            get_prompt(messages=[message(block), {**message(block), "role": "assistant"}])
        ).failures
        == 0
    )


def test_multiple_violations_reported_in_event_order():
    observed = report(update(), read(), get_prompt(messages=[]), caps={})
    assert observed.failures >= 6
    for index, rule in enumerate(("RES-008", "RES-005", "RES-010")):
        assert f"event[{index}]" in failures(observed, rule)
    subjects = [row.subject for row in observed.findings if row.subject != "session"]
    assert subjects == sorted(subjects)


def test_report_matches_suite_result_and_canonical_digest():
    observed = report(get_prompt())
    assert isinstance(observed, ResourcesConformanceReport)
    assert isinstance(observed, SuiteResult)
    assert all(isinstance(row, ConformanceFinding) for row in observed.findings)
    assert observed.as_document() == {
        **observed.model_dump(mode="json"),
        "failures": observed.failures,
        "sha256": sha256_canonical(observed.model_dump(mode="json")),
    }


def test_digest_repeatable_across_independent_runs():
    events = [subscription("subscribe"), update(), read(), get_prompt(messages=[])]
    assert report(*events).as_document()["sha256"] == report(*events).as_document()["sha256"]


def test_findings_never_contain_raw_payloads():
    secret = "private-sample-token"
    observed = report(
        read({"uri": URI, "blob": secret}, uri="pkg:/../" + secret),
        page("prompts/list", [prompt(name=secret), prompt(name=secret)]),
        {**update(), "params": {"uri": "pkg:" + secret}},
        {
            "method": "prompts/get",
            "params": {"name": secret},
            "error": {**ERROR, "message": secret, "data": {"private": secret}},
        },
    )
    assert observed.failures > 0
    for row in observed.findings:
        assert row.subject in {"event[0]", "event[1]", "event[2]", "event[3]", "session"}
        assert secret not in row.subject and secret not in row.message


def test_state_is_scoped_to_each_session():
    assert report(subscription("subscribe"), update(), declared_prompt()).failures == 0
    observed = report(update(), get_prompt())
    assert failures(observed, "RES-008")
    assert not failures(observed, "RES-010")
