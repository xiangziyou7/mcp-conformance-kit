# Verification profile for v0.2.0

## Session ownership

`verify(transport)` drives one fresh, serial client session. The caller owns the transport. Every exchange is checked before its payload reaches a protocol or tool check. Findings carry a rule identifier, subject, severity, status and message. Server exceptions become exchange failures. A failed initialization ends the session because subsequent checks depend on its capability declarations.

The client proposes MCP 2025-06-18 and recognizes the published 2024-11-05, 2025-03-26, 2025-06-18 and 2025-11-25 version strings. It exercises their shared request/response methods and structured tool output when declared. Exact replay selects the v0.1.0 exchange sequence for captures with that verifier's original initialization request.

## Wire boundary

| Transport | Contract |
| --- | --- |
| In-memory | Both directions undergo a JSON round trip. The handler cannot mutate the caller's request. |
| Stdio | An argument vector launches a local process. Pipes carry strict UTF-8 NDJSON with a 1 MiB per-frame cap including LF. A five-second deadline spans write and read. A bounded reader queue allows OS-independent pipe deadlines. Server notifications may arrive between replies. |
| Replay | Each record pairs a request object with an object or null response. A request must canonically equal the next recorded request including its ID type. The default record cap is 1 MiB. |

An outbound notification has a 50 ms default observation window. A later unexpected reply also disrupts the next request's ID check. The cap, deadline and observation window are configurable on the stdio constructor. Malformed output, EOF and deadlines close the stdio session. POSIX children share a dedicated process group. The Windows supervisor joins a kill-on-close Job Object before starting the server. Both paths reap the transport's direct child and release the pipes. The subprocess inherits the local account's permissions.

## Active checks

1. Send an optional pre-initialization call, negotiate capabilities, notify the server that initialization completed, and ping using a string ID.
2. Check the response version, typed ID, result/error exclusivity and error shape. Check invalid request, unknown method and invalid params responses.
3. Traverse each advertised collection twice. Each traversal tracks cursor tokens and identities and stops after at most 64 pages by default. Compare the complete ordered entries, including schema content. Check a cursor outside both observed cursor sets.
4. Inspect each listed tool and its input/output schemas. Construct a validated input. Exercise successful calls, non-object arguments, missing required keys, type changes, closed objects, enum exclusions and constraint boundaries where applicable. Check an unknown tool separately.
5. Read each listed resource, validate text and binary contents, and request an unknown URI. Walk template pages and check URI syntax and expression variables. For each prompt, supply example strings and then omit each required argument in turn. Check returned roles and typed content.
6. Send progress tokens with two pings and verify the response IDs. On stdio, write a pending ping, its cancellation and a second ping before reading replies. Allow the target to finish or be cancelled silently. Observe replies through the barrier ping and the notification window. Handler and paired-record transports observe the three exchanges serially. Probe an unknown cancellation ID separately.

## Contract artifacts

`capture_server_snapshot` negotiates a fresh session and follows the advertised tools, resources and prompts through their last pages. A failed exchange, repeated identity, invalid cursor or page-limit failure aborts capture. Inventory arrays are sorted by identity. SHA-256 covers the canonical JSON of the five contract fields. Loading a snapshot verifies its fingerprint.

`diff_server_snapshots` compares identities and reports changes using escaped JSON Pointer segments. An input type or enum may widen. An output type or enum may narrow while preserving the old consumer's guarantee. Added required input or prompt arguments, removed entries and removed capabilities break callers. Documentation changes are compatible. The checker compares individual declarations recursively and treats unrecognized schema assertion changes conservatively as breaking. It does not prove equivalence across arbitrary combinations of JSON Schema assertions.

`export_artifact_schemas` returns self-contained schema documents keyed by filename. `write_schema_bundle` writes their canonical ASCII JSON with one final LF, then writes `index.json` mapping each schema filename to SHA-256 over its exact bytes including that LF. The four documents describe the serialized Python artifact models.

Strict lifecycle, item uniqueness, invalid-cursor handling, tool descriptions, and repeatable ordering are release-profile expectations. For valid probes the server fixture must be prepared to produce a successful result. A tool that depends on an external record or authorization may require a test fixture with matching data.

## Schema coverage

The schema walker checks declarations and resolves local JSON Pointer references through objects, including escaped property names. It checks reference cycles in definitions, required-key membership, numeric intervals, positive multiples, string lengths, collection sizes, type declarations, and enum uniqueness. Schema assertions use JSON numeric equality while keeping booleans distinct. Decimal multiples use rational arithmetic.

Supported assertions include `type`, `const`, `enum`, `properties`, `required`, `additionalProperties`, `items`, `uniqueItems`, `$ref`, `$defs`, numeric bounds, `multipleOf`, and minimum/maximum lengths and sizes. Ordinary descriptive annotations are accepted. Unknown assertions, external references and inconclusive bounded witness searches produce a SKIP. An advertised root schema must declare object type, and recursive references fail this profile. Witness construction is limited to 1,024 nodes, 64 generated array elements per array and 4,096 generated characters per string.

The verifier checks the shape and fields of text, image, audio and embedded resource content, including base64 payloads. Successful calls with output schemas must return a matching structuredContent object. The reference server checks its three tool implementations directly, independently of the verifier's schema interpreter.

## Evidence and reproducibility

Passive transcript auditing checks the interactions actually present. Tool argument and output assertions become available when the capture contains the advertised schema. A partial capture can therefore yield fewer checks than a full active run. Exact active replay additionally enforces the original request sequence and end-of-file.

Canonical encoding sorts object keys, preserves array order, escapes non-ASCII text and rejects non-finite numbers. Wire decoding also rejects duplicate keys. The benchmark hashes scenario names, outcomes and semantic evidence. It includes canonical suite digests and the UTF-8 bytes of deterministic reports. It excludes durations, PIDs, temporary file names and OS newlines.

JUnit represents failures and skips as testcase children. SARIF 2.1.0 reports violations with the exchange subject as a logical location and the corresponding verifier source module as the physical artifact. HTML includes a status bar, an accessible text summary, individual findings and the suite digest. Server-controlled strings are escaped before rendering.

## Protocol references

- [MCP lifecycle](https://modelcontextprotocol.io/specification/2025-06-18/basic/lifecycle)
- [MCP pagination](https://modelcontextprotocol.io/specification/2025-06-18/server/utilities/pagination)
- [MCP tools](https://modelcontextprotocol.io/specification/2025-06-18/server/tools)
- [JSON-RPC 2.0](https://www.jsonrpc.org/specification)
- [OASIS SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)
