# Changelog

## [1.4.0]

- Added `mck check-tasks` and Python trace, fixture and report APIs for ten offline MCP task rules. The checker correlates bidirectional requests, tracks progress high-water marks and checks terminal states, cancellation, pagination and creation-time TTLs.
- Added task trace and report schemas to the eighteen-document 1.4.0 bundle. The release benchmark and HTML scorecard now cover all ten isolated task faults. The benchmark also exercises report digest and verdict verification.
- CI verifies the frozen TEX #24 winner's LF-normalized SHA-256 and runs the CLI against a reference task session. The 1.1.0 through 1.3.0 benchmark digests and 1.0.0 through 1.3.0 schema bundle bytes are preserved.

## [1.3.0]

- Added `mck check-resources --trace resources_trace.json [--out report.json]` and the Python trace, verifier and reference fixtures. Ten offline rules (`RES-001` through `RES-010`) cover resources, subscriptions, prompts and embedded content.
- Integrated the TEX #11 Best-of-2 hybrid after 2x2 cross-verification. The two candidate suites cover URI decoding, exclusive reply fields, rejected unadvertised methods and the shape of rejected read requests. The reconciled suites accept an empty resource capability and require a string when a pagination cursor is present.
- Added S15 for eight resource and subscription faults and S16 for two prompt and content faults. The 1.3.0 profile contains sixteen benchmark scenarios and sixteen artifact schemas. Earlier benchmark profiles retain their pinned digests and the three previous schema bundles retain their published bytes.
- Added exact replay of sessions captured with the 1.2.0 client.

## [1.2.0]

- Added `mck check-extensions --trace trace.json [--out report.json]` and a Python verifier for ordered sampling, elicitation and roots observations.
- Added ten named rules, one compliant mock trace and ten independent fault fixtures. S13 measures sampling and elicitation recall. S14 measures roots recall, including sibling-prefix access.
- Added a fourteen-scenario release benchmark, offline HTML scorecard panels and a fourteen-document Draft 2020-12 bundle. Select `--profile 1.2.0` for the new benchmark, report and schema CLI outputs. Existing defaults preserve the 1.1.0 digest and schema index.
- Added exact replay support for sessions recorded with the 1.1.0 client.

## [1.1.0]

- Added eight socket-free MCP authorization checks, an in-memory resource and issuer fixture, and the `check-auth` command.
- Added passive tool, prompt and resource inspection and baseline comparison through `audit-security`. Findings identify the affected declaration by JSON Pointer.
- Added authorization and tool-security report schemas and inline SVG scorecards. The 1.1.0 schema bundle extends the ten original documents to twelve.
- Added two deterministic benchmark matrices with pinned results. Exact transcript replay accepts the 1.0.0 client initialization record.
