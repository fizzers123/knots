"""NB-031: ``silver-anyrun`` on the demo world equals today's reads and the analysis answer.

- ``silver.events`` and ``silver.inventory``: today's ``fetch_events`` and
  ``fetch_inventory`` output (``support.assert_generic``);
- ``silver.sandbox_analyses``: every completed analysis of the history that the contract's
  ``SampleVerdictRecord`` accepts, with the fields the enrichment's file section reads
  (``kinds.sandbox.Analysis``: verdict, score, threat name, report reference) equal to
  today's ``analysis`` query answer for the demo sample; the others rejected.

Malformed items are added to the world's page (synthetic, fictional).
"""

import re
from pathlib import Path
from typing import Final

from pydantic import JsonValue, ValidationError

from vibesoar_connector_sdk import ConnectorEvent
from vibesoar_connector_sdk.kinds.sandbox import Analysis
from vibesoar_contracts.silver import SampleVerdictRecord
from vibesoar_worker.detection.normalize import known_entities

from .support import Extra, Silver, Today, assert_generic, assert_storable, read_today, run_silver

SOURCE: Final = "anyrun"
Json = dict[str, JsonValue]
ZIP_SHA256: Final = "3b7d1e9a5c2f8046b1d7e3a9c5f2086b4d1e7a3c9f5b2068d4a1e7c3b9f50261"
CLEAN_SHA256: Final = "b" * 64
TECHNIQUE: Final = re.compile(r"^T[0-9]{4}(\.[0-9]{3})?$")


def _history(event_id: str, kind: str, payload: Json, refs: list[JsonValue]) -> Json:
    return {
        **payload,
        "@knots.event": {
            "id": event_id,
            "kind": kind,
            "occurredAt": "2026-10-28T08:55:00Z",
            "entityIds": refs,
        },
    }


def _report(task: str, sha256: str, **fields: JsonValue) -> Json:
    return {
        "taskId": task,
        "status": "done",
        "mainObject": {"filename": "sample.bin", "sha256": sha256, "type": "exe"},
        "verdict": "no_threats",
        "score": 0,
        "mitre": [],
        **fields,
    }


HISTORY: Final = Extra(
    "/history",
    "data",
    after=(
        _history(
            "anyrun-nb031-clean",
            "analysis.completed",
            _report(
                "0b1c2d3e-0000-4000-8000-000000000031",
                CLEAN_SHA256,
                completedAt="2026-10-28T08:55:00Z",
                mitre=[{"id": "t1204.002"}, {"id": "T1204.002"}, {"id": "bogus"}],
                reportRef="anyrun-report-nb031",
            ),
            [f"file:{CLEAN_SHA256}", "ip:192.0.2.77", "domain:Updates.Example", "user:jmeier"],
        ),
        _history(
            "anyrun-nb031-verdict",
            "analysis.completed",
            _report("0b1c2d3e-0000-4000-8000-000000000032", "c" * 64, verdict="unknown"),
            [],
        ),
        _history(
            "anyrun-nb031-score",
            "analysis.completed",
            _report("0b1c2d3e-0000-4000-8000-000000000033", "d" * 64, score=300),
            [],
        ),
        _history(
            "anyrun-nb031-object",
            "analysis.completed",
            {"taskId": "0b1c2d3e-0000-4000-8000-000000000034", "verdict": "malicious"},
            [],
        ),
        _history("anyrun-nb031-started", "task.started", {"taskId": "nb031"}, []),
    ),
)


def project(event: ConnectorEvent) -> SampleVerdictRecord | None:
    """The contract's record of one completed analysis, or ``None`` when it refuses it."""
    payload = event.payload
    main = payload.get("mainObject")
    mitre = payload.get("mitre")
    ids = [m.get("id") for m in mitre if isinstance(m, dict)] if isinstance(mitre, list) else []
    found = [str(i).upper() for i in ids if isinstance(i, str) and TECHNIQUE.match(i.upper())]
    refs = [e for e in known_entities(event.entity_ids) if e.startswith(("ip:", "domain:"))]
    try:
        return SampleVerdictRecord.model_validate(
            {
                "sourceId": SOURCE,
                "fileId": f"file:{main.get('sha256')}" if isinstance(main, dict) else None,
                "taskId": payload.get("taskId"),
                "verdict": payload.get("verdict"),
                "score": payload.get("score"),
                "threatName": payload.get("threatName"),
                "techniques": list(dict.fromkeys(found)),
                "contactedIds": refs,
                "reportRef": payload.get("reportRef"),
                "completedAt": payload.get("completedAt"),
                **{
                    name: payload.get(name)
                    for name in (
                        "status",
                        "environment",
                        "mainObject",
                        "tags",
                        "mitre",
                        "droppedFiles",
                        "network",
                        "iocs",
                    )
                },
            }
        )
    except ValidationError:
        return None


def expected(today: Today) -> tuple[list[SampleVerdictRecord], set[str]]:
    records: list[SampleVerdictRecord] = []
    rejected: set[str] = set()
    for event in today.events:
        if event.kind != "analysis.completed":
            continue
        found = project(event)
        if found is None:
            rejected.add(event.id)
        else:
            records.append(found)
    return records, rejected


async def _run(tmp_path: Path) -> tuple[Today, Silver]:
    queries: dict[str, tuple[str, Json]] = {"demo": ("analysis", {"sha256": ZIP_SHA256})}
    today = await read_today(SOURCE, tmp_path, [HISTORY], queries)
    return today, run_silver(SOURCE, today)


async def test_events_and_inventory_are_todays_reads(tmp_path: Path) -> None:
    today, silver = await _run(tmp_path)
    assert len(today.events) == 6
    assert len(today.inventory) == 1
    assert_generic(SOURCE, silver, today)
    assert_storable(SOURCE, silver)


async def test_analyses_are_the_completed_reports_the_contract_accepts(tmp_path: Path) -> None:
    today, silver = await _run(tmp_path)
    records, rejected = expected(today)
    found = [SampleVerdictRecord.model_validate(r) for r in silver.records("sandbox_analyses")]
    assert found == records
    assert [r.file_id for r in records] == [f"file:{ZIP_SHA256}", f"file:{CLEAN_SHA256}"]
    assert records[1].techniques == ["T1204.002"]
    assert records[1].contacted_ids == ["ip:192.0.2.77", "domain:updates.example"]
    assert rejected == {"anyrun-nb031-verdict", "anyrun-nb031-score", "anyrun-nb031-object"}
    assert set(silver.result.rejected) == {silver.by_event[e] for e in rejected}


async def test_the_demo_analysis_reads_as_todays_analysis_answer(tmp_path: Path) -> None:
    today, silver = await _run(tmp_path)
    [answer] = today.queries["demo"].items
    report = Analysis.model_validate(answer)
    [demo] = [
        SampleVerdictRecord.model_validate(r)
        for r in silver.records("sandbox_analyses")
        if r["fileId"] == f"file:{ZIP_SHA256}"
    ]
    assert (demo.verdict, demo.score, demo.threat_name, demo.report_ref) == (
        report.verdict,
        report.score,
        report.threat_name,
        report.report_ref,
    )
    assert demo.task_id == answer["taskId"]
    assert demo.verdict == "malicious"
