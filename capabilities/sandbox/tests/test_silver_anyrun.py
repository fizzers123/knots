"""The test of `silver-anyrun.ipynb` (NB-031): sealed items of the two intake reads become
`silver.events`, `silver.inventory` and `silver.sandbox_analyses`, rejects are reported with
field names. Synthetic data only."""

from pathlib import Path
from typing import Final

import pytest
from knots import Json, JsonObject, SealedItem
from knots.testing import Flow, FlowResult, sealed_item

FLOW: Final = Flow.load(Path(__file__).resolve().parents[1] / "silver-anyrun.ipynb")
SOURCE: Final = "anyrun"
NOW: Final = "2026-10-28T09:00:00+00:00"
SHA256: Final = "3b7d1e9a5c2f8046b1d7e3a9c5f2086b4d1e7a3c9f5b2068d4a1e7c3b9f50261"
TASK: Final = "6a1f3c9e-2b7d-4e8a-9c41-5d0e7f2b8a63"


def history(kind: str, refs: list[str], **fields: Json) -> SealedItem:
    payload: JsonObject = {
        "taskId": TASK,
        "status": "done",
        "completedAt": "2026-10-28T08:48:30Z",
        "mainObject": {"filename": "Rechnung_2026-10.zip", "sha256": SHA256},
        "verdict": "malicious",
        "score": 100,
        "threatName": "VaultLeech Stealer",
        "mitre": [{"id": "T1566.001"}, {"id": "t1555.003"}, {"id": "T1566.001"}, {"id": "x"}],
        "reportRef": "anyrun-report-1",
    }
    for name, value in fields.items():
        if value is None:
            del payload[name]
        else:
            payload[name] = value
    record: JsonObject = {
        "id": "anyrun-evt-1",
        "kind": kind,
        "occurredAt": "2026-10-28T08:48:30Z",
        "entityIds": list(refs),
        "payload": payload,
    }
    return sealed_item(payload, request="history", record=record, source=SOURCE)


def run(*items: SealedItem, observed_at: str = NOW) -> FlowResult:
    return FLOW.run(
        inputs={f"bronze.{SOURCE}": list(items)}, parameters={"observed_at": observed_at}
    )


def test_a_completed_analysis_is_an_event_and_a_verdict() -> None:
    refs = [f"file:{SHA256}", "ip:203.0.113.47", "domain:Update-Check.example", "user:jmeier"]
    item = history("analysis.completed", refs)
    result = run(item)
    [event] = result.records("silver.events")
    assert (event["kind"], event["eventId"]) == ("analysis.completed", "anyrun-evt-1")
    assert result.records("silver.sandbox_analyses") == [
        {
            "sourceId": SOURCE,
            "fileId": f"file:{SHA256}",
            "taskId": TASK,
            "verdict": "malicious",
            "score": 100,
            "threatName": "VaultLeech Stealer",
            "techniques": ["T1566.001", "T1555.003"],
            "contactedIds": ["ip:203.0.113.47", "domain:update-check.example"],
            "reportRef": "anyrun-report-1",
            "completedAt": "2026-10-28T08:48:30+00:00",
            "status": "done",
            "environment": None,
            "mainObject": {"filename": "Rechnung_2026-10.zip", "sha256": SHA256},
            "tags": None,
            "mitre": [{"id": "T1566.001"}, {"id": "t1555.003"}, {"id": "T1566.001"}, {"id": "x"}],
            "droppedFiles": None,
            "network": None,
            "iocs": None,
        }
    ]
    assert {w.item for w in result.written} == {item.id}


def test_an_unfinished_report_keeps_what_it_has() -> None:
    item = history("analysis.completed", [], completedAt=None, verdict=None, mitre=None)
    [found] = run(item).records("silver.sandbox_analyses")
    assert (found["verdict"], found["completedAt"], found["techniques"]) == (None, None, [])


def test_the_report_keeps_what_the_sandbox_section_shows() -> None:
    """The report's parts as the sandbox lists them (NB-092); a field it leaves out stays
    out, a field KNOTS does not know is not kept."""
    exe = "e4a92c7f1b5d3086a2e4c9f71b5d3a08e6c2a4f9d1b7e305c8a2e6f4d0b9c713"
    item = history(
        "analysis.completed",
        [],
        environment="win11-x64",
        mainObject={"filename": "Rechnung_2026-10.zip", "sha256": SHA256, "type": "zip"},
        tags=["stealer", "motw-bypass"],
        mitre=[{"id": "T1566.001", "name": "Spearphishing Attachment"}],
        droppedFiles=[{"filename": "update.exe", "sha256": exe, "size": 1}],
        network={
            "dns": [{"domain": "update-check.example", "ip": "203.0.113.47"}],
            "connections": [{"ip": "203.0.113.47", "port": 443, "protocol": "https"}],
        },
        iocs=[{"type": "ip", "value": "203.0.113.47"}],
    )
    [found] = run(item).records("silver.sandbox_analyses")
    assert {k: found[k] for k in ("environment", "tags", "mitre", "droppedFiles")} == {
        "environment": "win11-x64",
        "tags": ["stealer", "motw-bypass"],
        "mitre": [{"id": "T1566.001", "name": "Spearphishing Attachment"}],
        "droppedFiles": [{"filename": "update.exe", "sha256": exe}],
    }
    assert found["mainObject"] == {
        "filename": "Rechnung_2026-10.zip",
        "sha256": SHA256,
        "type": "zip",
    }
    assert found["network"] == {
        "dns": [{"domain": "update-check.example", "ip": "203.0.113.47"}],
        "connections": [{"ip": "203.0.113.47", "port": 443, "protocol": "https"}],
    }
    assert found["iocs"] == [{"type": "ip", "value": "203.0.113.47"}]


def test_other_events_are_events_only() -> None:
    result = run(history("task.started", []))
    assert len(result.records("silver.events")) == 1
    assert result.records("silver.sandbox_analyses") == []


@pytest.mark.parametrize(
    ("fields", "rejected"),
    [
        ({"verdict": "unknown"}, ("verdict",)),
        ({"score": 300}, ("score",)),
        ({"mainObject": None}, ("mainObject",)),
    ],
)
def test_a_broken_report_is_rejected_and_stays_an_event(
    fields: dict[str, Json], rejected: tuple[str, ...]
) -> None:
    item = history("analysis.completed", [], **fields)
    result = run(item)
    assert result.rejected == {item.id: "schema"}
    assert result.skipped[0].fields == rejected
    assert len(result.records("silver.events")) == 1


def test_an_environment_item_is_inventory() -> None:
    record: JsonObject = {
        "entityId": f"file:{SHA256}",
        "kind": "file",
        "displayName": "Rechnung_2026-10.zip",
        "attributes": {"verdict": "malicious", "score": 100, "taskId": TASK},
    }
    item = sealed_item({"n": 1}, request="environment", record=record, source=SOURCE)
    result = run(item)
    [inventory] = result.records("silver.inventory")
    assert (inventory["entityId"], inventory["observedAt"]) == (f"file:{SHA256}", NOW)
    assert result.records("silver.sandbox_analyses") == []


def test_wide_or_unreadable_items_are_rejected() -> None:
    record: JsonObject = {
        "entityId": "file:" + "a" * 64,
        "kind": "file",
        "displayName": "wide",
        "attributes": {f"a{n}": n for n in range(65)},
    }
    wide = sealed_item({"n": 1}, request="environment", record=record, source=SOURCE)
    late = sealed_item(
        {"n": 2},
        request="history",
        record={"id": "x", "kind": "k", "occurredAt": "", "entityIds": [], "payload": {}},
        source=SOURCE,
    )
    assert run(wide, late).rejected == {wide.id: "schema", late.id: "normaliser_error"}


@pytest.mark.parametrize("observed_at", ["", "2026-10-28T09:00:00"])
def test_inventory_needs_the_time_of_its_read(observed_at: str) -> None:
    record: JsonObject = {"entityId": "file:" + "b" * 64, "kind": "file", "displayName": "b"}
    record["attributes"] = {}
    item = sealed_item({"n": 3}, request="environment", record=record, source=SOURCE)
    with pytest.raises(RuntimeError, match="observed_at"):
        run(item, observed_at=observed_at)


def test_items_of_other_requests_yield_nothing() -> None:
    other = sealed_item({"n": 1}, request="query", source=SOURCE)
    unmapped = sealed_item({"n": 2}, request="history", source=SOURCE)
    result = run(other, unmapped)
    assert (result.written, result.ignored) == ([], [other.id, unmapped.id])
