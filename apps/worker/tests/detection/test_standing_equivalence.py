"""FT-030, ADR 0025 S7: the move of KN-013's ``suppressions.yaml`` into the ``detection``
domain changes no detection outcome.

Three sources of the standing rules decide every signal of a day of the demo world (every
generated source, a fixed clock, through the built-in normalisers):

- ``code``: KN-013's table as it was, from ``detection-kn013-standing.json`` (written from
  ``default_suppressions()`` before ``suppressions.yaml`` was deleted);
- ``config``: the table now (``default_suppressions()``, the shipped baseline), and the
  demo content ``config/detection/`` compiled;
- the policy's own matcher (``standing_match``), which the domain's suite runs.

All three give the same rule for every signal. With the matching step on and no
suppression, nothing matches. The database side (the same rows with the step on or off)
is ``tests/signal_intake/test_suppression_equivalence.py``.
"""

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from vibesoar_connectors_mock.sources import build_sources
from vibesoar_contracts.enums import Classification
from vibesoar_policy.config.detection.active import use_detection
from vibesoar_policy.config.detection.compiler import compile_baseline, compile_detection
from vibesoar_policy.suppressions import MatchSignal, match, standing_match
from vibesoar_worker.detection.signals import (
    CorrelationInput,
    SuppressionTable,
    default_suppressions,
    table_of,
)
from vibesoar_worker.signals import normalisers
from vibesoar_worker.signals.normalisers.base import SignalRecord, Status

ROOT = Path(__file__).resolve().parents[4]
KN013 = ROOT / "packages" / "policy" / "tests" / "golden" / "detection-kn013-standing.json"
CONTENT = ROOT / "config" / "detection"
END = datetime(2026, 11, 12, 12, 0, tzinfo=UTC)


def kn013() -> SuppressionTable:
    return SuppressionTable.model_validate_json(KN013.read_text(encoding="utf-8"))


def content_table() -> SuppressionTable:
    files = {name: (CONTENT / f"{name}.yaml").read_bytes() for name in ("guardrails", "standing")}
    return table_of(compile_detection(files).standing)


async def demo_world() -> list[CorrelationInput]:
    """A day of every generated source, as the intake hands it to the correlator."""
    normalisers.reset()
    suite = build_sources(now=lambda: END, generate=True, scheduled_outages=False)
    found: list[CorrelationInput] = []
    for source in suite.all():
        normaliser = normalisers.normaliser_for(source.connector_id)
        assert normaliser is not None, source.connector_id
        events = await source.fetch_events(END - timedelta(days=1))
        for index, outcome in enumerate(normaliser.normalise(events)):
            if outcome.status is not Status.EMITTED or outcome.record is None:
                continue
            record = SignalRecord.model_validate(outcome.record)
            found.append(
                CorrelationInput(
                    id=f"00000000-0000-4000-8000-{index:012d}",
                    source_id=source.connector_id,
                    external_id=record.external_id,
                    kind=record.kind,
                    severity=record.severity,
                    title=record.title,
                    observed_at=record.observed_at,
                    entity_refs=tuple(record.entity_refs),
                    classification=record.classification,
                    category=record.category,
                    techniques=tuple(record.techniques),
                )
            )
    return found


def test_the_table_now_is_kn013s_byte_for_byte() -> None:
    assert default_suppressions() == kn013()
    assert default_suppressions().model_dump_json(by_alias=True) == kn013().model_dump_json(
        by_alias=True
    )
    assert content_table() == kn013()


async def test_version_1_changes_no_standing_outcome_on_the_demo_world() -> None:
    signals = await demo_world()
    assert len(signals) > 1000
    code, config, content = kn013(), default_suppressions(), content_table()
    standing = compile_baseline().standing
    decided: dict[str | None, int] = {}
    for signal in signals:
        before = code.match(signal)
        rule = None if before is None else before.id
        after = config.match(signal)
        assert (None if after is None else after.id) == rule, signal.external_id
        moved = content.match(signal)
        assert (None if moved is None else moved.id) == rule, signal.external_id
        policy = standing_match(
            standing,
            MatchSignal(
                source_id=signal.source_id,
                kind=signal.kind,
                severity=signal.severity,
                title=signal.title,
                classification=signal.classification,
                entity_ids=signal.entity_refs,
                category=signal.category,
            ),
        )
        assert (None if policy is None else policy.id) == rule, signal.external_id
        decided[rule] = decided.get(rule, 0) + 1
    assert decided.get(None, 0) > 0, "the day is not trivial: some signals stay unsuppressed"
    assert len([r for r in decided if r is not None]) >= 3, decided


async def test_the_matching_step_with_no_suppression_matches_nothing() -> None:
    signals = await demo_world()
    guardrails = compile_baseline().guardrails
    for signal in signals:
        found = match(
            MatchSignal(
                source_id=signal.source_id,
                kind=signal.kind,
                severity=signal.severity,
                title=signal.title,
                classification=signal.classification,
                entity_ids=signal.entity_refs,
                category=signal.category,
            ),
            [],
            guardrails,
            END,
        )
        assert found is None


def test_a_loaded_version_decides_the_standing_rules() -> None:
    """Version 2 drops a rule: once loaded, the correlator follows it, per signal."""
    text = (CONTENT / "standing.yaml").read_text(encoding="utf-8")
    start = text.index("  - id: sentinel-hunting-rules")
    files = {
        "guardrails": (CONTENT / "guardrails.yaml").read_bytes(),
        "standing": text[:start].encode(),
    }
    version_2 = compile_detection(files)
    hunting = CorrelationInput(
        id="00000000-0000-4000-8000-000000000001",
        source_id="sentinel",
        external_id="sa-1",
        kind=kn013().rules[-1].kinds[0],
        severity=kn013().rules[-1].severities[0],
        title="Hunting rule",
        observed_at=END,
        entity_refs=(),
        classification=Classification.CONFIDENTIAL,
    )
    assert default_suppressions().match(hunting) is not None
    with use_detection(version_2):
        assert default_suppressions().match(hunting) is None
    assert default_suppressions().match(hunting) is not None


@pytest.fixture(autouse=True)
def builtin_normalisers() -> Iterator[None]:
    normalisers.reset()
    yield
    normalisers.reset()
