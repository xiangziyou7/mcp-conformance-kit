"""Verify a fresh in-memory reference session."""

from mcp_conformance_kit import InMemoryServerTransport, verify
from mcp_conformance_kit.reference_servers import CompliantReferenceServer

transport = InMemoryServerTransport(CompliantReferenceServer())
try:
    result = verify(transport)
finally:
    transport.close()
print(f"{len(result.findings)} checks, {result.failures} failures, sha256 {result.digest}")
raise SystemExit(int(result.failures > 0))
