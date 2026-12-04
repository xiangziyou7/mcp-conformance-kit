# mcp-conformance-kit v1.4.0

[简体中文](README.zh-CN.md)

Run a reproducible contract check against a local Model Context Protocol server. The verifier negotiates a session, walks advertised collections, calls tools with schema-derived inputs, and reports the exact exchange that failed. A recorded session can also be audited offline.

Python 3.11+ · Apache-2.0 · Pydantic v2 · No MCP SDK, HTTP client, or external service.

## First run

```console
python -m pip install .
mck verify-stdio --cmd python -m mcp_conformance_kit.reference_servers --junit junit.xml --sarif findings.sarif --html scorecard.html
mck benchmark --profile 1.4.0 --check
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
| `mck check-resources --trace resources_trace.json --out report.json` | Check ordered resource, subscription and prompt observations offline |
| `mck check-tasks --trace tasks_trace.json --out report.json` | Check task lifecycle and bidirectional request and progress events offline |
| `mck benchmark --profile 1.4.0 --check --json` | Compare eighteen scenarios with the pinned release digest |
| `mck report --profile 1.4.0 --from-benchmark --out scorecard.html` | Standalone HTML scorecard with per-rule fixture results |
| `mck snapshot-stdio --cmd PROGRAM ARG... --out baseline.json` | Advertised server contract and SHA-256 fingerprint |
| `mck diff-contracts --baseline baseline.json --candidate candidate.json --fail-on-breaking --json` | Changes by JSON Pointer, with exit status 1 for breaking changes |
| `mck export-schemas --profile 1.4.0 --out-dir schemas` | Eighteen Draft 2020-12 schemas, their SHA-256 index and five versioned bundles |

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

## Offline resources, subscriptions and prompts

`check-resources` reads the server capabilities from the initialization result and an ordered `events` array. Rules `RES-001` through `RES-010` cover capability declarations, resource listings, pagination, URI templates, read requests and contents, subscriptions and updates, prompt declarations and returned messages. Prompt content can include an embedded resource.

```console
python -c "from pathlib import Path; from mcp_conformance_kit import canonical_json, reference_resources_trace; Path('resources_trace.json').write_text(canonical_json(reference_resources_trace()), encoding='utf-8')"
mck check-resources --trace resources_trace.json
```

The reference session exercises all ten rules. Pass a rule ID to `reference_resources_trace` to isolate one failure. For example, `RES-008` returns an update with no active subscription. The CLI prints a canonical JSON report, or writes it to the path supplied with `--out`.

## Offline tasks and progress

`check-tasks` reads a UTF-8 JSON object with a `server_name` and an ordered `events` array. Each event carries a direction, a nonnegative integer `timestamp_ms` and a JSON-RPC `message`. A task's TTL starts at its creation response. A JSON null TTL means the task never expires.

```console
python -c "from pathlib import Path; from mcp_conformance_kit import canonical_json, reference_tasks_trace; Path('tasks_trace.json').write_bytes(canonical_json(reference_tasks_trace()).encode('ascii'))"
mck check-tasks --trace tasks_trace.json --out report.json
```

The canonical report includes the first offending event index for each failed rule, observed task and progress counts, and a SHA-256 digest. To reproduce the CLI in Python, use `check_tasks_conformance(trace, strict=True)`. The Python default preserves the TEX #24 winner's legacy verdicts for null TTLs, invalid token declarations, malformed replies to unknown task lookups, and creation acknowledgements. To verify a saved report, parse it with `TasksConformanceReport.model_validate_json` and pass it to `verify_tasks_conformance_report`.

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

TEX #11 Best-of-2 cross-verification ran each candidate's tests against both implementations in a 2x2 matrix. The hybrid retains Candidate B's URI decoding checks and fixes the reply-field, capability-rejection and read-request gaps identified by Candidate A.

The 1.4.0 suite includes the sixteen scenarios from 1.3.0. S17 checks a clean task trace and ten traces that must each fail exactly one rule, `TASK-001` through `TASK-010`. S18 verifies the clean report and rejects both an altered observation count and a rehashed inconsistent verdict. The release script selects 1.4.0. The CLI defaults for `benchmark`, `report` and `export-schemas` select 1.1.0. Use `--profile` to select a later release.

To check your own offline HTTP adapter, pass an object implementing `handle(HttpRequest) -> HttpResponse` to `run_http_conformance(app)`. The SSE fixture provides a finite stream of at least three messages for the reconnect check. Use `mck check-http --defect replay_inclusive` to observe a duplicate on reconnect. The stress fixture accepts pending requests up to its configured limit and delivers responses in seeded virtual-time order. Use `mck stress --defect swapped_response_id --json` to inspect the correlation finding. Both commands also accept `--junit`, `--sarif` and `--html`.

```console
python -m pip install pytest ruff mypy
python -m pytest -q -W error
ruff check src tests benchmarks
ruff format --check src tests benchmarks
mypy --strict src
python benchmarks/run_suite.py --check
```

CI runs the same digest gate on Ubuntu and Windows with Python 3.11, 3.12 and 3.13. The composite Action accepts a JSON argument vector in `command` or a capture path in `transcript`. Supply `snapshot` with `command` to save an inventory, `baseline` and `candidate` together to gate a diff, or `schema-dir` to export schemas. With no input it runs the pinned benchmark. Select Python 3.11+ before calling the Action.

For the supported schema keywords, transport limits, and evidence model, see [Architecture](docs/ARCHITECTURE.md).
