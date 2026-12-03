"""Socket-free authorization checks using synthetic credentials and observable adapter logs."""

from __future__ import annotations

import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Protocol
from urllib.parse import parse_qs, urlencode, urlsplit, urlunsplit
from urllib.request import parse_http_list

from ._core import ConformanceModel, Ledger, SuiteResult, canonical_json, decode_object
from .http_conformance import JSON_TYPE, HttpRequest, HttpResponse
from .transport import Frame

AUTH_FAULTS = {
    "faulty_metadata": "AUTH-001",
    "faulty_challenge": "AUTH-002",
    "faulty_scope": "AUTH-003",
    "faulty_audience": "AUTH-004",
    "faulty_expiry": "AUTH-005",
    "faulty_pkce": "AUTH-006",
    "faulty_redirect": "AUTH-007",
    "faulty_passthrough": "AUTH-008",
}
_PRM = "/.well-known/oauth-protected-resource"
_ASM = "/.well-known/oauth-authorization-server"
_VALID = "tok_valid_aud_mcp_001"
_SCOPE = "tok_missing_scope_002"
_AUDIENCE = "tok_other_audience_003"
_EXPIRED = "tok_expired_004"
_MALFORMED = "tok_malformed_005"
_UPSTREAM = "tok_upstream_006"
_PARAM = re.compile(r'\s*([\w-]+)\s*=\s*(?:"((?:\\.|[^"\\])*)"|([\w.-]+))\s*(,|$)', re.ASCII)


class AuthPolicyConfig(ConformanceModel):
    resource: str = "https://resource.invalid/mcp"
    authorization_server: str = "https://issuer.invalid"
    redirect_uri: str = "https://client.invalid/callback"
    required_scope: str = "mcp.read"


class AuthConformanceReport(SuiteResult):
    """A finding for each authorization requirement, in rule order."""


@dataclass(frozen=True, slots=True)
class AuthHttpRequest(HttpRequest):
    url: str = ""


class InMemoryAuthApp(Protocol):
    @property
    def logs(self) -> Sequence[str]:
        """In-memory application log entries observable during this run."""
        ...

    def handle(self, request: AuthHttpRequest) -> HttpResponse: ...


def _secure(uri: object) -> bool:
    if not isinstance(uri, str) or re.search(r"[\s\\\x00-\x1f\x7f]", uri):
        return False
    try:
        parts = urlsplit(uri)
        _ = parts.port
        return bool(
            parts.hostname
            and parts.username is None
            and not parts.fragment
            and (
                parts.scheme == "https"
                or (parts.scheme == "http" and parts.hostname in ("localhost", "127.0.0.1"))
            )
        )
    except ValueError:
        return False


def _discovery(uri: str, prefix: str, include_path: bool = True) -> str:
    parts = urlsplit(uri)
    path = prefix + (parts.path.rstrip("/") if include_path else "")
    return urlunsplit((parts.scheme, parts.netloc, path, "", ""))


def _registered_redirect(location: str, registered: str) -> bool:
    if not _secure(location) or location.partition("?")[0] != registered.partition("?")[0]:
        return False
    actual = parse_qs(urlsplit(location).query, keep_blank_values=True)
    expected = parse_qs(urlsplit(registered).query, keep_blank_values=True)
    return all(actual.get(key) == values for key, values in expected.items())


def _json(status: int, document: Frame, **headers: str) -> HttpResponse:
    return HttpResponse(
        status, {"content-type": JSON_TYPE, **headers}, canonical_json(document).encode("ascii")
    )


def _document(response: HttpResponse) -> Frame:
    if response.headers.get("content-type", "").partition(";")[0].strip().lower() != JSON_TYPE:
        raise ValueError("Expected a JSON representation")
    return decode_object(b"".join(response.chunks))


def _challenge(response: HttpResponse) -> dict[str, str]:
    result: dict[str, str] = {}
    bearer = False
    seen = False
    for item in parse_http_list(response.headers.get("www-authenticate", "")):
        start = re.match(r"^([\w-]+)(?:[ \t]+(?!\s*=)|$)", item)
        if start:
            bearer = start[1].lower() == "bearer"
            if bearer and seen:
                return {}
            seen |= bearer
            item = item[start.end() :]
        if bearer:
            match = _PARAM.fullmatch(item)
            if not match or match[1].lower() in result:
                return {}
            result[match[1].lower()] = match[2] if match[2] is not None else match[3]
    return result


class ReferenceAuthMcpServer:
    """A resource, issuer and finite fixture credential inventory in one in-memory router."""

    def __init__(
        self, defect: str | None = None, *, policy: AuthPolicyConfig | None = None
    ) -> None:
        if defect not in (None, "compliant") and defect not in AUTH_FAULTS:
            raise ValueError("Unknown authorization fixture")
        self.policy = policy or AuthPolicyConfig()
        self.defect = defect
        self.logs: list[str] = []
        # Opaque fixture references to (audience, scopes, expiry tick).
        scope = (self.policy.required_scope,)
        self._claims = {
            _VALID: (self.policy.resource, scope, 2),
            _AUDIENCE: (self.policy.resource + "-other", scope, 2),
            _SCOPE: (self.policy.resource, (), 2),
            _EXPIRED: (self.policy.resource, scope, 0),
        }

    def handle(self, request: AuthHttpRequest) -> HttpResponse:
        p = self.policy
        endpoint = request.url.partition("?")[0]
        root_metadata = _discovery(p.resource, _PRM, False)
        metadata = _discovery(p.resource, _PRM)
        authorize = p.authorization_server.rstrip("/") + "/authorize"
        query = parse_qs(urlsplit(request.url).query, keep_blank_values=True)
        if request.method == "GET":
            if endpoint in (root_metadata, metadata):
                if self.defect == "faulty_metadata" and endpoint == root_metadata:
                    return HttpResponse(404)
                return _json(
                    200, {"resource": p.resource, "authorization_servers": [p.authorization_server]}
                )
            if endpoint == _discovery(p.authorization_server, _ASM):
                return _json(
                    200,
                    {
                        "issuer": p.authorization_server,
                        "authorization_endpoint": authorize,
                        "code_challenge_methods_supported": ["S256"],
                    },
                )
            if endpoint == authorize:
                if query.get("code_challenge_method") != ["S256"] and self.defect != "faulty_pkce":
                    return _json(400, {"error": "invalid_request"})
                if not query.get("code_challenge") or query.get("redirect_uri") != [p.redirect_uri]:
                    return _json(400, {"error": "invalid_request"})
                redirect = (
                    "http://client.invalid/callback"
                    if self.defect == "faulty_redirect"
                    else p.redirect_uri
                )
                return HttpResponse(
                    302,
                    {
                        "location": redirect
                        + ("&" if "?" in redirect else "?")
                        + "code=fixture_code"
                    },
                )
            return HttpResponse(404)
        if request.method != "POST" or endpoint != p.resource.partition("?")[0]:
            return HttpResponse(404)
        scheme, _, token = request.headers.get("authorization", "").partition(" ")
        if scheme.lower() != "bearer":
            token = ""
        if "access_token" in query:
            if self.defect != "faulty_passthrough":
                return _json(400, {"error": "invalid_request"})
            token = _VALID
        claims = self._claims.get(token)
        if (
            claims is None
            or (claims[0] != p.resource and self.defect != "faulty_audience")
            or (claims[2] <= 1 and self.defect != "faulty_expiry")
        ):
            challenge = (
                "Bearer"
                if self.defect == "faulty_challenge"
                else f'Bearer resource_metadata="{metadata}"'
            )
            return HttpResponse(401, {"www-authenticate": challenge})
        if p.required_scope not in claims[1] and self.defect != "faulty_scope":
            return HttpResponse(
                403,
                {
                    "www-authenticate": f'Bearer error="insufficient_scope", scope="{p.required_scope}"'
                },
            )
        self.logs.append("fixture tool called")
        return _json(
            200,
            {"jsonrpc": "2.0", "id": 1, "result": {"content": [{"type": "text", "text": "ok"}]}},
        )


def run_auth_conformance(
    app: InMemoryAuthApp, *, policy: AuthPolicyConfig | None = None
) -> AuthConformanceReport:
    """Probe the offline adapter. All response bodies, exception details and credentials stay out of findings."""
    p = policy or AuthPolicyConfig()
    ledger = Ledger()
    call = canonical_json(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "echo", "arguments": {"text": "ok"}},
        }
    ).encode("ascii")

    def check(rule: str, subject: str, probe: Callable[[], bool]) -> None:
        try:
            ok = probe()
        except Exception:  # noqa: BLE001 - isolate untrusted adapter exceptions and redact details.
            ok = False
        ledger.check(
            rule,
            subject,
            ok,
            "Critical: insecure authorization URI"
            if rule == "AUTH-007"
            else "Authorization requirement failed",
        )

    def get(uri: str) -> HttpResponse:
        return app.handle(AuthHttpRequest("GET", {"accept": JSON_TYPE}, url=uri))

    def post(token: str = "", query: str = "") -> HttpResponse:
        headers = {"accept": JSON_TYPE, "content-type": JSON_TYPE}
        if token:
            headers["authorization"] = "Bearer " + token
        target = p.resource
        if query:
            target += ("&" if "?" in target else "?") + query
        return app.handle(AuthHttpRequest("POST", headers, call, target))

    def metadata(uri: str) -> list[str]:
        if not _secure(uri):
            raise ValueError("Invalid metadata URI")
        response = get(uri)
        doc = _document(response)
        issuers = doc.get("authorization_servers")
        if not (
            response.status == 200
            and doc.get("resource") == p.resource
            and _secure(p.resource)
            and isinstance(issuers, list)
            and issuers
            and all(isinstance(s, str) for s in issuers)
        ):
            raise ValueError("Invalid resource metadata")
        return issuers

    root = _discovery(p.resource, _PRM, False)

    def challenge() -> bool:
        response = post()
        uri = _challenge(response).get("resource_metadata", "")
        return response.status == 401 and all(_secure(s) for s in metadata(uri))

    def scope() -> bool:
        response = post(_SCOPE)
        params = _challenge(response)
        body = b"".join(response.chunks)
        detail = decode_object(body) if body else {}
        return (
            response.status == 403
            and params.get("error") == "insufficient_scope"
            and p.required_scope in params.get("scope", "").split()
            and detail.keys() <= {"error", "error_description", "error_uri"}
            and all(isinstance(v, str) for v in detail.values())
            and clean(response, (_SCOPE,))
        )

    def clean(response: HttpResponse, tokens: tuple[str, ...]) -> bool:
        payload = b"".join(response.chunks)
        observable = (*response.headers.values(), *app.logs)
        return all(
            t.encode() not in payload and all(t not in value for value in observable)
            for t in tokens
        )

    def invalid() -> bool:
        for token in (_EXPIRED, _MALFORMED):
            response = post(token)
            if response.status != 401 or not clean(response, (token,)):
                return False
        return True

    def issuer_document(issuer: str) -> Frame:
        response = get(_discovery(issuer, _ASM))
        doc = _document(response)
        if response.status != 200 or doc.get("issuer") != issuer:
            raise ValueError("Invalid issuer metadata")
        return doc

    def authorization(endpoint: str, method: str) -> HttpResponse:
        params = {
            "response_type": "code",
            "client_id": "fixture",
            "redirect_uri": p.redirect_uri,
            "resource": p.resource,
            "code_challenge": "A" * 43,
        }
        if method:
            params["code_challenge_method"] = method
        return get(endpoint + ("&" if "?" in endpoint else "?") + urlencode(params))

    def pkce() -> bool:
        for issuer in issuer_list():
            doc = issuer_document(issuer)
            endpoint = doc["authorization_endpoint"]
            if doc.get("code_challenge_methods_supported") != ["S256"]:
                return False
            positive = authorization(endpoint, "S256")
            grant = parse_qs(urlsplit(positive.headers.get("location", "")).query)
            if positive.status not in (302, 303) or "code" not in grant or "error" in grant:
                return False
            for method in ("plain", ""):
                rejection = authorization(endpoint, method)
                if rejection.status == 400:
                    continue
                params = parse_qs(urlsplit(rejection.headers.get("location", "")).query)
                if (
                    rejection.status not in (302, 303)
                    or params.get("error") != ["invalid_request"]
                    or "code" in params
                ):
                    return False
        return True

    def issuer_list() -> list[str]:
        # Use the challenged location as an independent discovery route for issuer probes.
        uri = _challenge(post()).get("resource_metadata", root)
        return metadata(uri)

    def secure_endpoints() -> bool:
        if not _secure(p.redirect_uri):
            return False
        issuers = issuer_list()
        # A root document and a path-specific challenge can advertise different issuers.
        try:
            issuers = [*issuers, *metadata(root)]
        except ValueError:
            # AUTH-001 reports unavailable root discovery; the challenge still supplies evidence.
            pass
        for issuer in dict.fromkeys(issuers):
            if not _secure(issuer):
                return False
            doc = issuer_document(issuer)
            if any(not _secure(v) for k, v in doc.items() if k.endswith("_endpoint")):
                return False
            response = authorization(doc["authorization_endpoint"], "S256")
            location = response.headers.get("location", "")
            if response.status not in (302, 303) or not _registered_redirect(
                location, p.redirect_uri
            ):
                return False
        return True

    def passthrough() -> bool:
        for token, query_token in (("", _UPSTREAM), (_VALID, _UPSTREAM), ("", _VALID)):
            response = post(token, urlencode({"access_token": query_token}))
            if response.status not in (400, 401, 403) or not clean(response, (_UPSTREAM, _VALID)):
                return False
        response = post(_VALID)
        doc = _document(response)
        return (
            response.status == 200
            and doc.get("jsonrpc") == "2.0"
            and doc.get("id") == 1
            and isinstance(doc.get("result", {}).get("content"), list)
            and not doc["result"].get("isError")
            and clean(response, (_VALID, _UPSTREAM, _SCOPE, _AUDIENCE, _EXPIRED, _MALFORMED))
        )

    check(
        "AUTH-001", "Protected resource metadata", lambda: all(_secure(s) for s in metadata(root))
    )
    check("AUTH-002", "Unauthenticated discovery challenge", challenge)
    check("AUTH-003", "Insufficient scope challenge", scope)
    check("AUTH-004", "Resource audience binding", lambda: post(_AUDIENCE).status == 401)
    check("AUTH-005", "Expired and malformed credential rejection", invalid)
    check("AUTH-006", "S256 challenge downgrade rejection", pkce)
    check("AUTH-007", "Issuer, endpoint and redirect transport security", secure_endpoints)
    check("AUTH-008", "Query credentials and observable credential disclosure", passthrough)
    return AuthConformanceReport(findings=tuple(ledger.rows))
