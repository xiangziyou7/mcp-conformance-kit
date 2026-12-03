import json
from math import ceil

import pytest

from mcp_conformance_kit import StressConfig, run_stress_suite
from mcp_conformance_kit.cli import main
from mcp_conformance_kit.reference_servers import FAULT_MATRIX, STRESS_FAULTS, ReferenceServer


class RecordingServer(ReferenceServer):
    def __init__(self, width):
        super().__init__(width)
        self.now = 0
        self.starts = {}
        self.delays = []
        self.cancelled = []
        self.ids = []

    def submit(self, request, due):
        accepted = super().submit(request, due)
        if accepted:
            self.starts[request["id"]] = self.now
        return accepted

    def notify(self, frame):
        self.cancelled.append(frame["params"]["requestId"])
        return super().notify(frame)

    def poll(self, now):
        assert now > self.now
        self.now = now
        replies = super().poll(now)
        for r in replies:
            self.ids.append(r["id"])
            self.delays.append(now - self.starts[r["id"]])
        return replies


@pytest.mark.parametrize("seed", [0, 1, -1, 12345])
@pytest.mark.parametrize("count,width", [(2, 2), (7, 3), (8, 8), (33, 4), (200, 16)])
def test_correlation_virtual_clock_and_actual_cancellation(seed, count, width):
    config = StressConfig(requests=count, max_in_flight=width, seed=seed)
    target = RecordingServer(width)
    report = run_stress_suite(config, target)
    assert report.failures == 0 and report == run_stress_suite(config)
    assert report.peak_in_flight == width and report.backpressure_count >= 1
    assert report.out_of_order >= 1
    assert target.cancelled == ["cancel-pending"]
    assert target.cancelled[0] not in target.ids
    assert set(target.ids) == {i // 2 if i % 2 == 0 else str(i // 2) for i in range(count)}
    assert report.delivered == len(target.ids) == count
    delays = sorted(target.delays)
    for p in (50, 95, 99):
        assert getattr(report.latency_ticks, f"p{p}") == delays[ceil(count * p / 100) - 1]
    assert report.latency_ticks.max == max(delays)


@pytest.mark.parametrize("seed", [0, 7, 99])
@pytest.mark.parametrize("count,width", [(2, 2), (5, 2), (12, 6), (29, 8)])
@pytest.mark.parametrize("defect,rule", STRESS_FAULTS.items())
def test_independent_fault_signatures(seed, count, width, defect, rule):
    report = run_stress_suite(
        StressConfig(seed=seed, requests=count, max_in_flight=width), ReferenceServer(width, defect)
    )
    assert {r.rule for r in report.findings if r.status == "fail"} == {rule}


@pytest.mark.parametrize("alter", ["type", "payload", "notification", "unknown", "version"])
def test_arbitrary_peer_cannot_mix_echo_payloads_or_reply_to_cancel(alter):
    class Peer(ReferenceServer):
        def notify(self, frame):
            super().notify(frame)
            return {} if alter == "notification" else None

        def poll(self, now):
            replies = super().poll(now)
            for row in replies:
                if alter == "type" and type(row["id"]) is int:
                    row["id"] = True
                elif alter == "payload":
                    row["result"]["structuredContent"]["text"] = "cross-request"
                elif alter == "unknown":
                    row["id"] = "unissued"
                elif alter == "version":
                    row["jsonrpc"] = "1.0"
            return replies

    result = run_stress_suite(server=Peer())
    rule = "STRESS-005" if alter == "notification" else "STRESS-002"
    assert any(r.rule == rule and r.status == "fail" for r in result.findings)


@pytest.mark.parametrize(
    "args",
    [
        {"requests": 1},
        {"max_in_flight": 1},
        {"requests": 3},
        {"requests": True},
        {"seed": "3"},
        {"max_in_flight": 257},
    ],
)
def test_invalid_config(args):
    with pytest.raises(ValueError):
        StressConfig(**args)


def test_cli_stress_exit_codes_and_metrics(capsys):
    assert main(["stress", "--seed", "7", "--json"]) == 0
    body = json.loads(capsys.readouterr().out)
    assert body["failures"] == 0 and body["latency_ticks"]["p50"] <= body["latency_ticks"]["p99"]
    assert main(["stress", "--defect", "swapped_response_id"]) == 1
    assert main(["stress", "--max-in-flight", "0"]) == 2
    assert len(FAULT_MATRIX) == 20
