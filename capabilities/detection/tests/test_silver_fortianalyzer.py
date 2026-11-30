"""FortiAnalyzer flow: synthetic log records end to end."""

from pathlib import Path

from knots.testing import Flow

FLOW = Flow.load(Path(__file__).resolve().parents[1] / "silver-fortianalyzer.ipynb")


def log(event_id: str, kind: str = "alert", **payload: object) -> dict[str, object]:
    body: dict[str, object] = {
        "alertid": "faz-0000000001",
        "alerttime": 1_793_088_000,
        "logtype": "ips",
        "severity": "critical",
        "attack": "Cobalt.Strike.Beacon",
        "devname": "FGT-ZH-CORE-01",
        "srcip": "192.0.2.40",
        "dstip": "203.0.113.47",
        "user": "PRIVATBANK\\rkeller",
    }
    body.update(payload)
    return {"id": event_id, "kind": kind, "occurredAt": "2026-10-27T08:00:00Z", "payload": body}


def test_an_ips_log_is_an_alert() -> None:
    [signal] = FLOW.run([log("f1")]).signals
    assert signal == {
        "externalId": "faz-0000000001",
        "kind": "alert",
        "severity": "critical",
        "title": "Cobalt.Strike.Beacon from 192.0.2.40 (ips)",
        "observedAt": "2026-10-27T08:00:00+00:00",
        "entityRefs": ["ip:192.0.2.40", "ip:203.0.113.47", "user:rkeller"],
        "category": "network-ips",
    }


def test_a_traffic_log_is_an_event_and_needs_no_source() -> None:
    item = log("f2", "event", logtype="traffic", severity="info", attack="", srcip=None)
    [signal] = FLOW.run([item]).signals
    assert signal["kind"] == "event"
    assert signal["title"] == "traffic (traffic)"
    assert signal["severity"] == "informational"


def test_a_time_out_of_range_is_rejected() -> None:
    assert FLOW.run([log("f3", alerttime=12)]).rejected == {"f3": "schema"}
