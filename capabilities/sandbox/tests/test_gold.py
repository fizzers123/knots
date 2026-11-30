"""The test of `gold.ipynb` of sandbox (NB-043): the Silver ANY.RUN analyses become
`gold.sandbox.sample_verdicts` as they are, read from `anyrun` only; a record the contract
refuses is counted, never written. Synthetic data only."""

from pathlib import Path
from typing import Final

from knots import JsonObject
from knots.testing import Flow, FlowResult

FLOW: Final = Flow.load(Path(__file__).resolve().parents[1] / "gold.ipynb")
ANALYSES: Final = "silver.sandbox_analyses@anyrun"
ZIP_SHA256: Final = "3b7d1e9a5c2f8046b1d7e3a9c5f2086b4d1e7a3c9f5b2068d4a1e7c3b9f50261"


def analysis(sha256: str = ZIP_SHA256, **fields: object) -> JsonObject:
    record: JsonObject = {
        "sourceId": "anyrun",
        "fileId": f"file:{sha256}",
        "taskId": "0b1c2d3e-0000-4000-8000-000000000043",
        "verdict": "malicious",
        "score": 100,
        "threatName": "Credential stealer",
        "techniques": ["T1204.002", "T1555"],
        "contactedIds": ["ip:203.0.113.47", "domain:cdn-update.example"],
        "reportRef": "anyrun-report-nb043",
        "completedAt": "2026-10-28T08:55:00Z",
    }
    record.update({k: v for k, v in fields.items() if isinstance(v, str | int)})
    return record


def run(*records: JsonObject) -> FlowResult:
    return FLOW.run(inputs={ANALYSES: list(records)})


def test_an_analysis_is_its_verdict() -> None:
    record = analysis()
    assert run(record).records("gold.sandbox.sample_verdicts") == [record]


def test_every_analysis_in_order() -> None:
    first, second = analysis(), analysis("b" * 64, verdict="no_threats", score=0)
    result = run(first, second)
    assert result.records("gold.sandbox.sample_verdicts") == [first, second]


def test_only_anyrun_is_read() -> None:
    result = FLOW.run(
        inputs={"silver.sandbox_analyses@another-sandbox": [analysis("c" * 64)], ANALYSES: []}
    )
    assert result.written == []


def test_a_record_the_contract_refuses_is_counted_and_not_written() -> None:
    result = run(analysis("d" * 64, score=300), analysis())
    assert [r["fileId"] for r in result.records("gold.sandbox.sample_verdicts")] == [
        f"file:{ZIP_SHA256}"
    ]
    assert [r.dataset for r in result.refused] == ["gold.sandbox.sample_verdicts"]
