import hashlib
import json
from pathlib import Path

import pytest

from mcp_conformance_kit import (
    InMemoryServerTransport,
    TranscriptReplayTransport,
    canonical_json,
    export_artifact_schemas,
    verify,
    write_schema_bundle,
)
from mcp_conformance_kit.reference_servers import CompliantReferenceServer

SCHEMAS = Path(__file__).resolve().parents[1] / "schemas"
LEGACY = "artifact-schemas-1.0.0.json"
LEGACY_SHA256 = "20656618dbd252f3d6f85f73b6b825866142a6417679287bdca6f7689e230481"


def test_frozen_legacy_bytes_and_individual_schemas(tmp_path):
    frozen = (SCHEMAS / LEGACY).read_bytes()
    assert hashlib.sha256(frozen).hexdigest() == LEGACY_SHA256
    original = json.loads(frozen)
    current = export_artifact_schemas()
    assert {k: current[k] for k in original} == original
    assert current.keys() - original.keys() == {
        "AuthConformanceReport.schema.json",
        "SecurityAuditReport.schema.json",
    }
    write_schema_bundle(tmp_path)
    assert (tmp_path / LEGACY).read_bytes() == frozen
    assert (tmp_path / "artifact-schemas-1.1.0.json").read_bytes() == (
        SCHEMAS / "artifact-schemas-1.1.0.json"
    ).read_bytes()


@pytest.mark.parametrize("version", ["1.0.0", "1.2.0"])
def test_exact_replay_with_previous_initialize(tmp_path, version):
    server = CompliantReferenceServer()
    records = []

    def record(frame):
        if frame.get("method") == "initialize":
            frame["params"]["clientInfo"]["version"] = version
        reply = server(frame)
        if frame.get("method") == "initialize" and "result" in reply:
            reply["result"]["serverInfo"]["version"] = version
        records.append(canonical_json({"request": frame, "response": reply}))
        return reply

    reference = verify(InMemoryServerTransport(record))
    assert reference.failures == 0
    path = tmp_path / "session.ndjson"
    path.write_bytes(("\n".join(records) + "\n").encode("ascii"))
    replay = TranscriptReplayTransport(path)
    try:
        assert verify(replay) == reference
        replay.assert_exhausted()
    finally:
        replay.close()
