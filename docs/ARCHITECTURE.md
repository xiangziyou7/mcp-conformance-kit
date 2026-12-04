# Verification profile for v1.3.0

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

`export_artifact_schemas` returns self-contained schema documents keyed by filename. `write_schema_bundle` writes their canonical ASCII JSON with one final LF, then writes `index.json` mapping each schema filename to SHA-256 over its exact bytes including that LF. The 1.0.0 bundle contains the suite, finding, snapshot and diff models, CLI conformance report, HTTP report, stress report, benchmark summary, SARIF output and digest index. The 1.1.0 bundle adds `AuthConformanceReport` and `SecurityAuditReport`. A regression test checks the frozen 1.0.0 file hash and the equality of all ten original documents.

Strict lifecycle, item uniqueness, invalid-cursor handling, tool descriptions, and repeatable ordering are release-profile expectations. For valid probes the server fixture must be prepared to produce a successful result. A tool that depends on an external record or authorization may require a test fixture with matching data.

## Schema coverage

The schema walker checks declarations and resolves local JSON Pointer references through objects, including escaped property names. It checks reference cycles in definitions, required-key membership, numeric intervals, positive multiples, string lengths, collection sizes, type declarations, and enum uniqueness. Schema assertions use JSON numeric equality while keeping booleans distinct. Decimal multiples use rational arithmetic.

Supported assertions include `type`, `const`, `enum`, `properties`, `required`, `additionalProperties`, `items`, `uniqueItems`, `$ref`, `$defs`, numeric bounds, `multipleOf`, and minimum/maximum lengths and sizes. Ordinary descriptive annotations are accepted. Unknown assertions, external references and inconclusive bounded witness searches produce a SKIP. An advertised root schema must declare object type, and recursive references fail this profile. Witness construction is limited to 1,024 nodes, 64 generated array elements per array and 4,096 generated characters per string.

The verifier checks the shape and fields of text, image, audio and embedded resource content, including base64 payloads. Successful calls with output schemas must return a matching structuredContent object. The reference server checks its three tool implementations directly, independently of the verifier's schema interpreter.

## Evidence and reproducibility

Passive transcript auditing checks the interactions actually present. Tool argument and output assertions become available when the capture contains the advertised schema. A partial capture can therefore yield fewer checks than a full active run. Exact active replay additionally enforces the original request sequence and end-of-file.

Canonical encoding sorts object keys, preserves array order, escapes non-ASCII text and rejects non-finite numbers. Wire decoding also rejects duplicate keys. The benchmark hashes scenario names, outcomes and semantic evidence. It includes canonical suite digests and the UTF-8 bytes of deterministic reports. It excludes durations, PIDs, temporary file names and OS newlines.

JUnit represents failures and skips as testcase children. SARIF 2.1.0 reports violations with the exchange subject as a logical location and the corresponding verifier source module as the physical artifact. HTML includes a status bar, an accessible text summary, individual findings and the suite digest. Server-controlled strings are escaped before rendering.

## Streamable HTTP sessions and resumability

The in-memory adapter handles one HTTP request at a time. Headers are case-insensitive immutable snapshots. The profile accepts JSON POSTs and negotiates JSON or a message event stream. A successful initialize allocates a session and negotiates the protocol version. Requests that follow carry both values. DELETE discards the session, its MCP state and its replay history. The fixture applies an exact Origin allowlist before dispatch, including on GET and DELETE. Origin absence is allowed for local clients.

| Rule | Observation |
| --- | --- |
| HTTP-001 | Missing and non-JSON media types cause rejection. |
| HTTP-002 | JSON and SSE each return a correlated ping. An unsupported Accept value yields 406. |
| HTTP-003 | Session IDs distinguish clients. Missing, unknown and terminated IDs fail. Another session survives DELETE. |
| HTTP-004 | Malformed and unsupported protocol versions fail. The negotiated version still works. |
| HTTP-005 | An explicit allowed origin succeeds and an untrusted origin receives 403. |
| HTTP-006 | Every frame carries an ID, event type and data. Reconnecting with each cursor returns exactly its remaining stream suffix. |
| HTTP-007 | Notifications receive 202 with zero response bytes. |
| HTTP-008 | Malformed JSON and a valid oversized JSON body fail. The session can still ping. |

For the finite replay fixture, each fresh GET opens a distinct stream containing three JSON-RPC notifications. Event IDs identify the session, stream and position. POST streams have independent cursors. A reconnect after the final event returns an empty event stream. LF and CRLF are accepted, including boundaries inside UTF-8 code points. The parser accumulates raw bytes through a complete line before decoding. A blank line dispatches a complete frame. Custom adapters should provide at least three events on the initial GET and configure the probe with their allowed origin and payload limit.

## Concurrent correlation and backpressure

`run_stress_suite` accepts a fresh initialized echo adapter implementing `submit`, `notify` and `poll`. Admission queues a request with a virtual completion tick. The verifier fills the window, attempts one more submission, cancels a pending request and retries admission. It advances a monotonic clock through each wave, with a seeded permutation of completion ticks. A finite drain deadline also terminates a run with a missing response.

Integer and string IDs with the same spelling carry different echo payloads. Each completion must match an issued ID and both text and structured echo data. A set tracks the first delivery of each ID. The report records refusals, peak admission, completions that follow a later submission, and nearest-rank p50, p95, p99 and maximum latency from admission to observed delivery. Units are virtual ticks. These measurements describe the scheduled fixture workload.

## Release fault matrix

`reference_servers.FAULT_MATRIX` maps each release fixture to its required rule. Each row runs against a fresh fixture. Detection requires a failed finding with the listed rule. The original `DEFECTS` tuple enumerates the stdio fixtures accepted by `FaultyReferenceServer`. The HTTP module also provides individual switches for testing the other seven HTTP rules.

| Fault | Required rule | Injected behavior |
| --- | --- | --- |
| notification-response | rpc.notification | Replies to an outbound notification |
| stringified-id | rpc.id | Converts an integer ID to a string |
| result-and-error | rpc.exclusive | Returns both result and error |
| cursor-loop | list.cycle | Repeats a pagination cursor |
| duplicate-tool | list.unique | Advertises the same tool name twice |
| missing-required | tool.outcome | Accepts an echo call missing its required field |
| malformed-content | tool.content | Omits text from a text result |
| unknown-method | rpc.response | Drops the method-not-found response |
| unstable-order | list.determinism | Changes discovery order between traversals |
| version-crash | rpc.exchange | Raises on an invalid JSON-RPC version |
| malformed-resource | resource.contents | Emits invalid text and binary fields |
| unknown-resource | resource.unknown | Reports success for an unknown resource |
| missing-prompt-argument | prompt.required | Accepts an omitted required argument |
| invalid-prompt-role | prompt.messages | Emits an unsupported prompt role |
| cancel-response | cancel.silence | Replies to a cancellation notification |
| replay_inclusive | HTTP-006 | Replays the cursor event a second time |
| duplicate_response_id | STRESS-001 | Delivers a completed response twice |
| swapped_response_id | STRESS-002 | Exchanges IDs between two pending echo responses |
| dropped_response | STRESS-003 | Omits a scheduled completion |
| unbounded_buffer_overflow | STRESS-004 | Admits the request beyond the configured bound |

## Offline authorization profile

`run_auth_conformance(app, policy=...)` calls an in-memory adapter's `handle(AuthHttpRequest)` and reads its `logs` sequence. The request extends the HTTP fixture's method, normalized headers and body with a URL used for local routing. The adapter owns a resource endpoint, issuer metadata and a deterministic authorization endpoint. The reference uses opaque fixture credentials with an audience, scope set and expiry tick. The fixture client requests an echo tool result. Applications adapting this profile must provision equivalent synthetic test identities and expose the log sink they want checked.

| Rule | Observation |
| --- | --- |
| AUTH-001 | The root well-known resource metadata endpoint returns a JSON object identifying the configured resource and at least one permitted issuer. |
| AUTH-002 | The unauthenticated request receives a 401 Bearer challenge. Its metadata URL resolves to a valid document for the same resource. |
| AUTH-003 | A credential lacking the required scope receives a 403 insufficient-scope challenge naming the required scope. |
| AUTH-004 | A credential issued for a different resource receives a 401. |
| AUTH-005 | Expired and malformed credentials receive a 401. Their values are absent from observable headers, bodies and logs. |
| AUTH-006 | Each issuer advertises S256. The offline authorization flow accepts an S256 challenge and rejects plain and omitted methods. |
| AUTH-007 | Issuer, authorization endpoints and redirect locations require HTTPS. HTTP is permitted for the exact loopback hosts `localhost` and `127.0.0.1`. |
| AUTH-008 | Query credentials are rejected with and without an Authorization header. An authorized call succeeds and its credential stays out of the response and observable logs. |

The fixture models discovery and authorization-code responses entirely in memory. The report records the rule and outcome. Coverage of token signing, TLS deployment and application logs outside the adapter requires separate evidence. The discovery and challenge formats follow [RFC 9728](https://www.rfc-editor.org/rfc/rfc9728), [RFC 8414](https://www.rfc-editor.org/rfc/rfc8414) and [RFC 6750](https://www.rfc-editor.org/rfc/rfc6750).

## Snapshot security audit

`audit_tool_security(snapshot, policy=...)` rechecks the snapshot fingerprint and inspects inventory descriptions, prompt arguments and tool schema descriptions. SEC-001 matches concealed instructions. SEC-002 checks invisible formatting and bidi controls. SEC-003 checks invocation redirection and collisions after Unicode normalization, case folding and punctuation removal. SEC-005 applies the configured character and consecutive blank-line limits. SEC-006 checks high-risk parameter names for string bounds, patterns or enumerated values, including constraints reached through local references.

`detect_rug_pull(before, after, policy=...)` includes the static findings for the candidate. SEC-004 compares retained tools and reports description changes, newly permitted additional properties and added optional diagnostic strings. A documentation-only rewrite can pass contract compatibility and still warrant review. Both fingerprints appear in the comparison report. A fingerprint checks content integrity. The caller establishes baseline provenance.

The default `ToolSecurityPolicy` allows 2,000 description characters and 15 consecutive blank lines. It checks the parameter names `command`, `cmd`, `path` and `url`. Customize `max_description_chars`, `max_blank_lines` and `high_risk_parameters` for a specific inventory. These are deterministic review signals over the captured declarations. The benchmark measures their coverage on named fixtures.

## v1.x compatibility

The public serial transports, findings, contract fingerprints and exit codes retain the v0.x wire formats. Exact active replay recognizes v0.1.0, v0.2.0, v1.0.0, v1.1.0 and v1.2.0 initialization records. The benchmark keeps the first six scenarios in their original array. Its SHA-256 covers canonical JSON with one `scenarios` array containing all entries in order. The 1.1.0 and 1.2.0 profiles retain their pinned twelve- and fourteen-entry digests. The release script runs the sixteen-entry 1.3.0 profile.

Use `export_artifact_schemas(profile="1.3.0")` or `write_schema_bundle(directory, profile="1.3.0")` for the sixteen schemas. The 1.2.0 profile added `ExtensionsTrace.schema.json` and `ExtensionsConformanceReport.schema.json`. The 1.3.0 profile adds `ResourcesTrace.schema.json` and `ResourcesConformanceReport.schema.json`. The default export produces the 1.1.0 index. The versioned bundles can coexist in the same directory.

## Offline client extensions

`run_extensions_conformance` accepts one normalized trace. Copy `initialize.params.capabilities` from the client into `capabilities`. Pair each captured server request with its client reply and record the method, request `params` and successful reply `result` in an event. A JSON-RPC failure uses `error` with an integer code and string message. Capability and request checks also run for failed calls. A missing successful result produces a finding. The notification event carries just its method. The collector supplies `file/access` events at the point of tool or resource access, with `source`, `operation` and `uri`. Event order determines which root list applies.

| Rule | Evidence checked |
| --- | --- |
| EXT-001 | A sampling request requires the client's sampling capability object. |
| EXT-002 | The request has user or assistant messages with text, image or audio content, a positive integer token limit and finite priorities from zero through one. |
| EXT-003 | A successful result has a role, content and model. The optional stop reason accepts protocol and provider-defined strings. If the collector observed token-limit truncation, set the event's `truncated` field to true. The corresponding stop reason must be `maxTokens`. |
| EXT-004 | A form request requires the client's elicitation capability object. |
| EXT-005 | The requested object declares flat primitive properties, valid required names and type-compatible enums. Supported field constraints include numeric bounds and string lengths. String formats act as annotations. |
| EXT-006 | Accepted content satisfies the declared fields, constraints and required list. Declined and cancelled replies omit the content field entirely. An invalid form makes comparison of accepted values inconclusive. |
| EXT-007 | An English-language review heuristic checks the message, field names, titles and descriptions for secret requests. A prompt such as `Use a redacted value.` explicitly instructs the user how to respond safely. |
| EXT-008 | Listing needs the roots capability. A change notification additionally needs literal `listChanged: true`. |
| EXT-009 | Each root is an absolute file URI. Validation checks the authority, escapes and decoded path, rejects traversal and ambiguous separators, and compares normalized segment tuples for duplicates. |
| EXT-010 | Each file observation shares the authority and complete leading path segments of a declared root. The root itself is included. A fresh list replaces the previous one atomically. A change notification invalidates the old list until a new one arrives. |

The checker compares URI paths lexically and performs no filesystem I/O. Host names are case-insensitive, `localhost` denotes the local authority, and drive letters normalize to uppercase. Other path segments are case-sensitive. The evidence covers the supplied events. A collector that needs to establish physical containment across symbolic links must record resolved targets. Findings identify the event by JSON Pointer and omit captured values. The report SHA-256 covers the canonical findings object. The exported JSON also contains the failure count.

## Specifications

- [MCP lifecycle](https://modelcontextprotocol.io/specification/2025-06-18/basic/lifecycle)
- [MCP pagination](https://modelcontextprotocol.io/specification/2025-06-18/server/utilities/pagination)
- [MCP tools](https://modelcontextprotocol.io/specification/2025-06-18/server/tools)
- [JSON-RPC 2.0](https://www.jsonrpc.org/specification)
- [OASIS SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)
- [MCP sampling](https://modelcontextprotocol.io/specification/2025-06-18/client/sampling)
- [MCP elicitation](https://modelcontextprotocol.io/specification/2025-06-18/client/elicitation)
- [MCP roots](https://modelcontextprotocol.io/specification/2025-06-18/client/roots)
