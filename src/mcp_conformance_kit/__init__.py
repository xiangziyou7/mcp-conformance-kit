"""Offline MCP contract verification."""

from ._core import (
    KIT_VERSION as __version__,
)
from ._core import (
    CheckSeverity,
    CheckStatus,
    ConformanceFinding,
    ConformanceModel,
    SuiteResult,
    canonical_json,
    sha256_canonical,
)
from .protocol_checks import verify
from .schema_diff import (
    ContractDiffReport,
    ServerContractSnapshot,
    capture_server_snapshot,
    diff_server_snapshots,
)
from .schemas import export_artifact_schemas, write_schema_bundle
from .transcript import audit_transcript
from .transport import (
    InMemoryServerTransport,
    McpTransport,
    StdioSubprocessTransport,
    TranscriptReplayTransport,
)

__all__ = [
    "CheckSeverity",
    "CheckStatus",
    "ConformanceFinding",
    "ConformanceModel",
    "ContractDiffReport",
    "InMemoryServerTransport",
    "McpTransport",
    "ServerContractSnapshot",
    "StdioSubprocessTransport",
    "SuiteResult",
    "TranscriptReplayTransport",
    "__version__",
    "audit_transcript",
    "canonical_json",
    "capture_server_snapshot",
    "diff_server_snapshots",
    "export_artifact_schemas",
    "sha256_canonical",
    "verify",
    "write_schema_bundle",
]
