# Changelog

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
