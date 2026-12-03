import json
import socket
from urllib.parse import parse_qs, urlsplit

import pytest

from mcp_conformance_kit import (
    AUTH_FAULTS,
    AuthConformanceReport,
    AuthPolicyConfig,
    HttpResponse,
    ReferenceAuthMcpServer,
    canonical_json,
    run_auth_conformance,
)
from mcp_conformance_kit.cli import main

RULES = tuple(f"AUTH-{n:03}" for n in range(1, 9))


def failed(report):
    return {row.rule for row in report.findings if row.status == "fail"}


def document(value, status=200):
    return HttpResponse(status, {"Content-Type": "application/json"}, json.dumps(value).encode())


class Adapter:
    def __init__(self, modify, policy=None):
        self.fixture = ReferenceAuthMcpServer(policy=policy)
        self.modify = modify
        self.logs = self.fixture.logs

    def handle(self, request):
        response = self.fixture.handle(request)
        return self.modify(request, response) or response


@pytest.mark.parametrize("preset", ["compliant", *AUTH_FAULTS])
def test_matrix_offline_exact_rule_deterministic_cli(preset, capsys, monkeypatch):
    def no_socket(*args, **kwargs):
        pytest.fail("Adapter attempted to open a socket")

    monkeypatch.setattr(socket, "socket", no_socket)
    app = ReferenceAuthMcpServer(preset)
    report = run_auth_conformance(app)
    assert isinstance(report, AuthConformanceReport)
    assert tuple(r.rule for r in report.findings) == RULES
    assert failed(report) == ({AUTH_FAULTS[preset]} if preset in AUTH_FAULTS else set())
    assert run_auth_conformance(app) == report
    assert main(["check-auth", "--server", preset, "--json"]) == int(bool(report.failures))
    output = json.loads(capsys.readouterr().out)
    assert output.pop("sha256") == report.digest
    assert output.pop("failures") == report.failures
    assert AuthConformanceReport.model_validate(output) == report
    assert "tok_" not in canonical_json(report)


@pytest.mark.parametrize(
    "response",
    [
        HttpResponse(404),
        HttpResponse(200, {"content-type": "text/html"}, b"{}"),
        HttpResponse(200, {"content-type": "application/json"}, b"{"),
        HttpResponse(200, {"content-type": "application/json"}, b'{"resource":1,"resource":2}'),
        document([]),
        document({}),
        document(
            {"resource": "https://other.invalid", "authorization_servers": ["https://as.invalid"]}
        ),
        *(
            document({"resource": AuthPolicyConfig().resource, "authorization_servers": issuers})
            for issuers in (
                None,
                [],
                {},
                [None],
                "https://as.invalid",
            )
        ),
    ],
)
def test_root_discovery_requires_valid_document(response):
    app = Adapter(
        lambda req, _: response if req.url.endswith("/oauth-protected-resource") else None
    )
    assert failed(run_auth_conformance(app)) == {"AUTH-001"}


@pytest.mark.parametrize(
    "issuers", [["relative"], ["http://as.invalid"], ["https://issuer.invalid", ""]]
)
def test_root_issuer_transport_checked_even_when_challenge_uses_another_document(issuers):
    response = document({"resource": AuthPolicyConfig().resource, "authorization_servers": issuers})
    app = Adapter(
        lambda req, _: response if req.url.endswith("/oauth-protected-resource") else None
    )
    assert failed(run_auth_conformance(app)) == {"AUTH-001", "AUTH-007"}


@pytest.mark.parametrize(
    "uri",
    [
        "http://issuer.invalid",
        "http://localhost.invalid",
        "http://127.0.0.10",
        "ftp://localhost",
        "//issuer.invalid",
        "https:///missing-host",
        "https://issuer.invalid:65536",
        "https://issuer.invalid:wrong",
        "https://@issuer.invalid",
        "https://issuer.invalid/#fragment",
        "https://issuer.invalid /path",
        "https://issuer.invalid\\folder",
    ],
)
def test_reject_insecure_redirect_in_actual_location(uri):
    def mutate(req, resp):
        if resp.status == 302:
            target, sep, fragment = uri.partition("#")
            return HttpResponse(302, {"location": target + "?code=fixture_code" + sep + fragment})

    report = run_auth_conformance(Adapter(mutate))
    assert failed(report) == {"AUTH-007"}
    assert "Critical" in report.findings[6].message


@pytest.mark.parametrize(
    "origin", ["http://localhost:8200", "http://127.0.0.1:8201", "https://issuer.invalid"]
)
def test_configured_issuer_resource_and_redirect(origin):
    config = AuthPolicyConfig(
        resource=origin + "/mcp",
        authorization_server=origin + "/tenant",
        redirect_uri=origin + "/callback",
        required_scope="reader",
    )
    report = run_auth_conformance(ReferenceAuthMcpServer(policy=config), policy=config)
    assert not failed(report)


@pytest.mark.parametrize(
    "scheme",
    [
        "Basic",
        "Bearer",
        'Bearer realm="fixture"',
        'Bearer resource_metadata="relative"',
        'Bearer resource_metadata="http://issuer.invalid/prm"',
        'Bearer resource_metadata="https://missing.invalid/mcp"',
    ],
)
def test_challenge_dereferenced_and_validated(scheme):
    def mutate(req, resp):
        if (
            req.method == "POST"
            and "authorization" not in req.headers
            and not urlsplit(req.url).query
        ):
            return HttpResponse(401, {"WWW-Authenticate": scheme})

    assert "AUTH-002" in failed(run_auth_conformance(Adapter(mutate)))


def test_auth_param_order_case_multiple_schemes_and_quoted_comma():
    def mutate(req, resp):
        if resp.status == 401:
            params = resp.headers["www-authenticate"].removeprefix("Bearer ")
            return HttpResponse(
                401, {"WWW-Authenticate": 'Basic realm="fixture", bEaReR realm="a,b", ' + params}
            )

    assert not failed(run_auth_conformance(Adapter(mutate)))


@pytest.mark.parametrize(
    "status,params,body",
    [
        (200, 'error="insufficient_scope", scope="mcp.read"', b""),
        (403, 'scope="mcp.read"', b""),
        (403, 'error="insufficient_scope"', b""),
        (403, 'error="insufficient_scope", scope="mcp.reader"', b""),
        (403, 'error="other", scope="mcp.read"', b""),
        (403, 'error="insufficient_scope", scope="mcp.read"', b'{"result":{"content":[]}}'),
        (403, 'error="insufficient_scope", scope="mcp.read", scope="mcp.other"', b""),
    ],
)
def test_scope_enforcement(status, params, body):
    def mutate(req, resp):
        if resp.status == 403:
            return HttpResponse(status, {"www-authenticate": "Bearer " + params}, body)

    assert failed(run_auth_conformance(Adapter(mutate))) == {"AUTH-003"}


@pytest.mark.parametrize(
    "probe, rule",
    [
        ("tok_expired_004", "AUTH-005"),
        ("tok_malformed_005", "AUTH-005"),
        ("tok_valid_aud_mcp_001", "AUTH-008"),
        ("tok_upstream_006", "AUTH-008"),
    ],
)
@pytest.mark.parametrize("channel", ["body", "header", "log"])
def test_credential_reflection_and_safe_evidence(probe, rule, channel):
    def mutate(req, resp):
        if probe not in req.headers.get("authorization", "") + req.url:
            return None
        if channel == "log":
            app.logs.append(probe)
        elif channel == "header":
            return HttpResponse(resp.status, {**resp.headers, "fixture-detail": probe}, resp.body)
        elif resp.status == 200:
            return document({"jsonrpc": "2.0", "id": 1, "result": {"content": [{"text": probe}]}})
        else:
            return document({"error_description": probe}, resp.status)

    app = Adapter(mutate)
    report = run_auth_conformance(app)
    assert rule in failed(report)
    assert probe not in canonical_json(report)


@pytest.mark.parametrize("methods", [None, [], "S256", ["plain"], ["S256", "plain"], ["s256"]])
def test_advertised_pkce_methods(methods):
    def mutate(req, resp):
        if "/.well-known/oauth-authorization-server" in req.url:
            meta = json.loads(resp.body)
            if methods is None:
                del meta["code_challenge_methods_supported"]
            else:
                meta["code_challenge_methods_supported"] = methods
            return document(meta)

    assert failed(run_auth_conformance(Adapter(mutate))) == {"AUTH-006"}


@pytest.mark.parametrize("method", ["plain", ""])
def test_actual_pkce_negative_probes(method):
    def mutate(req, resp):
        parts = urlsplit(req.url)
        if (
            parts.path == "/authorize"
            and parse_qs(parts.query).get("code_challenge_method", [""])[0] == method
        ):
            return HttpResponse(302)

    assert failed(run_auth_conformance(Adapter(mutate))) == {"AUTH-006"}


def test_success_control_prevents_deny_all_pass():
    app = Adapter(lambda req, resp: HttpResponse(401) if req.method == "POST" else None)
    assert "AUTH-008" in failed(run_auth_conformance(app))


def test_scope_denial_with_tool_contents_nested_in_error():
    def mutate(req, resp):
        if resp.status == 403:
            return HttpResponse(
                403, resp.headers, b'{"error":{"result":{"content":[{"text":"fixture"}]}}}'
            )

    assert failed(run_auth_conformance(Adapter(mutate))) == {"AUTH-003"}


def test_secure_custom_resource_with_query_and_registered_redirect_query():
    policy = AuthPolicyConfig(
        resource="https://other.invalid/mcp", redirect_uri="https://client.invalid/cb?view=small"
    )
    assert not failed(run_auth_conformance(ReferenceAuthMcpServer(policy=policy), policy=policy))
    policy = policy.model_copy(update={"resource": policy.resource + "?fixture=1"})

    def mutate(req, resp):
        if resp.status == 302:
            return HttpResponse(
                302, {"location": resp.headers["location"].replace("view=small", "view=other")}
            )

    assert failed(run_auth_conformance(Adapter(mutate, policy), policy=policy)) == {"AUTH-007"}


def test_pkce_rejection_via_oauth_error_redirect():
    def mutate(req, resp):
        if urlsplit(req.url).path == "/authorize" and resp.status == 400:
            return HttpResponse(
                302, {"location": "https://client.invalid/callback?error=invalid_request"}
            )

    assert not failed(run_auth_conformance(Adapter(mutate)))


def test_exceptions_are_isolated_and_redacted():
    def raises(*_):
        raise RuntimeError("tok_fixture_exception")

    report = run_auth_conformance(Adapter(raises))
    assert failed(report) == set(RULES)
    assert "tok_fixture" not in canonical_json(report)


def test_unknown_preset():
    with pytest.raises(ValueError):
        ReferenceAuthMcpServer("unknown")
