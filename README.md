# mcp-conformance-kit v1.2.0

[简体中文](README.zh-CN.md)

Run a reproducible contract check against a local Model Context Protocol server. The verifier negotiates a session, walks advertised collections, calls tools with schema-derived inputs, and reports the exact exchange that failed. A recorded session can also be audited offline.

Python 3.11+ · Apache-2.0 · Pydantic v2 · No MCP SDK, HTTP client, or external service.

## First run

```console
python -m pip install .
mck verify-stdio --cmd python -m mcp_conformance_kit.reference_servers --junit junit.xml --sarif findings.sarif --html scorecard.html
mck benchmark --profile 1.2.0 --check
```

To see a failing contract, run the same verifier with the fixture below. The report identifies the missing text field in a tool result.

```console
mck verify-stdio --cmd python -m mcp_conformance_kit.reference_servers --defect malformed-content
```

The active suite **executes advertised tools**. Use a local test server with disposable state and fixtures that accept representative schema-valid arguments. The default profile checks pre-initialization rejection, stable ordering, and invalid cursors. Use `--relaxed-lifecycle` for a server that requires initialization as the first exchange. Collection checks follow advertised capabilities. An unsupported schema assertion produces a visible SKIP.

## Commands

| Command | Output |
| --- | --- |
| `mck verify-stdio --cmd PROGRAM ARG... --json` | Canonical JSON findings, failure count and SHA-256 |
| `mck verify-transcript --input session.ndjson --json` | Passive checks for recorded exchanges |
| `mck check-http --json` | Streamable HTTP and SSE findings for the in-memory reference app |
| `mck stress --seed 7 --requests 64 --max-in-flight 8 --json` | Typed ID correlation, queue admission and virtual latency percentiles |
| `mck check-auth --server compliant --json` | Eight offline OAuth authorization checks |
| `mck audit-security --snapshot candidate.json --baseline baseline.json --json` | Static tool security findings and changes since a trusted snapshot |
| `mck check-extensions --trace trace.json --out report.json` | Sampling, form elicitation and roots findings for one captured session |
| `mck benchmark --profile 1.2.0 --check --json` | Fourteen scenarios compared with the pinned release digest |
| `mck report --profile 1.2.0 --from-benchmark --out scorecard.html` | Standalone HTML scorecard including both extension matrices |
| `mck snapshot-stdio --cmd PROGRAM ARG... --out baseline.json` | Advertised server contract and SHA-256 fingerprint |
| `mck diff-contracts --baseline baseline.json --candidate candidate.json --fail-on-breaking --json` | Changes by JSON Pointer, with exit status 1 for breaking changes |
| `mck export-schemas --profile 1.2.0 --out-dir schemas` | Fourteen Draft 2020-12 schemas, their SHA-256 index and three versioned bundles |

The full executable name is `mcp-conformance-kit`. Arguments go directly to the child process. If a child needs a verifier option such as `--json`, place the report options first and pass the entire command after `--cmd --`. Exit status 0 means the performed checks passed, 1 means a contract failure or digest mismatch, and 2 means an input, usage or I/O error.

## Offline client extensions

`check-extensions` reads one UTF-8 JSON object containing the client's advertised capabilities and ordered observations. For example, save this as `trace.json` and run the command in the table. The two events produce three passing checks. Omit `--out` to print canonical JSON.

```json
{
  "capabilities": {"roots": {}},
  "events": [
    {"method": "roots/list", "result": {"roots": [{"uri": "file:///workspace/app"}]}},
    {"method": "file/access", "source": "tool", "operation": "read", "uri": "file:///workspace/app/data"}
  ]
}
```

`reference_extensions_trace()` supplies a complete compliant fixture. Pass a rule ID such as `EXT-010` to obtain its single-fault variant. The trace format and the ten rules are described in the architecture guide. [Architecture](docs/ARCHITECTURE.md#offline-client-extensions)

## Authorization and tool security

`mck check-auth` exercises a synthetic resource server and authorization server in memory. The eight rules cover metadata discovery, bearer challenges, scope and audience enforcement, token expiry, S256 downgrade rejection, secure URI handling and token disclosure. Compare the default result with `mck check-auth --server faulty_scope --json` to see AUTH-003 fail. Supply a socket-free adapter to `run_auth_conformance` to exercise another implementation of this profile.

Capture a contract with `snapshot-stdio`, then pass the file to `audit-security --snapshot`. The audit reads descriptions and schema declarations. Findings identify the affected field by JSON Pointer. Add `--baseline` to check retained tools for rewritten descriptions, widened inputs and newly added diagnostic parameters. Keep the baseline from a trusted release. A fingerprint detects changes to the captured contents. Both commands accept `--html`, `--junit` and `--sarif`.

## Transcripts and Python API

To gate an upgrade, capture the baseline and candidate in fresh sessions with `snapshot-stdio`, then run `diff-contracts` on the two files. Snapshot capture uses initialization and discovery only. The diff checks input constraints, output guarantees, inventory entries, prompt arguments and capabilities. Omit `--fail-on-breaking` to inspect changes with exit status 0.

Store one JSON object per UTF-8 line. Pair each outgoing request with its incoming response. Use JSON null for notification silence. This one-line file is a complete ping audit.

```json
{"request":{"jsonrpc":"2.0","id":"ping","method":"ping"},"response":{"jsonrpc":"2.0","id":"ping","result":{}}}
```

The CLI audits the supplied records in order. For exact replay of the active suite, pass a capture of that suite to `TranscriptReplayTransport` and call `assert_exhausted()` after verification.

```python
from mcp_conformance_kit import InMemoryServerTransport, verify
from mcp_conformance_kit.reference_servers import CompliantReferenceServer

transport = InMemoryServerTransport(CompliantReferenceServer())
try:
    result = verify(transport)
finally:
    transport.close()
print(result.failures, result.digest)
```

## Release gates

The release suite covers the original twelve scenarios and two client-extension matrices. S13 checks seven sampling and elicitation faults. S14 checks three roots faults, including a sibling directory with the same string prefix. Both require zero false positives on the compliant fixture. Concatenate `scenarios` and `extended_scenarios` to reproduce the digest over all fourteen entries. The CLI defaults for `benchmark`, `report` and `export-schemas` preserve the twelve-entry 1.1.0 profile. The release script selects 1.2.0.

To check your own offline HTTP adapter, pass an object implementing `handle(HttpRequest) -> HttpResponse` to `run_http_conformance(app)`. The SSE fixture provides a finite stream of at least three messages for the reconnect check. Use `mck check-http --defect replay_inclusive` to observe a duplicate on reconnect. The stress fixture accepts pending requests up to its configured limit and delivers responses in seeded virtual-time order. Use `mck stress --defect swapped_response_id --json` to inspect the correlation finding. Both commands also accept `--junit`, `--sarif` and `--html`.

```console
python -m pip install pytest ruff mypy
python -m pytest -q
ruff check src tests benchmarks
ruff format --check src tests benchmarks
mypy --strict src
python benchmarks/run_suite.py --check
```

CI runs the same digest gate on Ubuntu and Windows with Python 3.11, 3.12 and 3.13. The composite Action accepts a JSON argument vector in `command` or a capture path in `transcript`. Supply `snapshot` with `command` to save an inventory, `baseline` and `candidate` together to gate a diff, or `schema-dir` to export schemas. With no input it runs the pinned benchmark. Select Python 3.11+ before calling the Action.

For the supported schema keywords, transport limits, and evidence model, see [Architecture](docs/ARCHITECTURE.md).
