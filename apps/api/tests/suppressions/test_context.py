"""FT-030 step 2c without a database: the incident's context lines ("N signals on <entity>
were suppressed by SUP-n"), the signal filter ``suppressionId`` and a signal's
``suppressionId`` in the contract."""

from datetime import UTC, datetime, timedelta
from uuid import UUID

from vibesoar_api.signals.service import filters, to_contract
from vibesoar_api.suppressions.reads import EntityCount, context_items
from vibesoar_contracts.signals import SignalDisposition, SignalKind, SignalQuery, SignalSeverity
from vibesoar_contracts.suppressions import MAX_CONTEXT_ITEMS, SuppressionState
from vibesoar_db.models import Signal

NOW = datetime(2026, 11, 21, 9, tzinfo=UTC)
PRINTER_IP = "ip:198.51.100.110"
PRINTER = "device:prt-zh-01"


def count(sid: str, entity: str, n: int, minutes: int = 0) -> EntityCount:
    return EntityCount(sid, entity, n, NOW - timedelta(minutes=minutes))


def test_context_lines_most_first_and_only_what_the_caller_reads() -> None:
    """``SUP-3`` is a suppression the caller may not read. Of two lines with as many signals,
    the newer comes first."""
    counts = [
        count("SUP-1", PRINTER_IP, 24, minutes=5),
        count("SUP-1", PRINTER, 3),
        count("SUP-2", PRINTER_IP, 24, minutes=1),
        count("SUP-3", PRINTER, 99),
    ]
    states = {"SUP-1": SuppressionState.ACTIVE, "SUP-2": SuppressionState.SUSPENDED}
    items, truncated = context_items(counts, states, frozenset({"SUP-1", "SUP-2"}))
    assert [(i.suppression_id, i.entity_id, i.count) for i in items] == [
        ("SUP-2", PRINTER_IP, 24),
        ("SUP-1", PRINTER_IP, 24),
        ("SUP-1", PRINTER, 3),
    ]
    assert items[0].state is SuppressionState.SUSPENDED
    assert not truncated
    assert "SUP-3" not in {i.suppression_id for i in items}, "never named, not even counted"


def test_context_lines_are_bounded() -> None:
    counts = [count(f"SUP-{n}", PRINTER, 1, minutes=n) for n in range(1, MAX_CONTEXT_ITEMS + 6)]
    states = {c.suppression_id: SuppressionState.ACTIVE for c in counts}
    items, truncated = context_items(counts, states, frozenset(states))
    assert len(items) == MAX_CONTEXT_ITEMS
    assert truncated


def test_the_signal_filter_names_the_suppression() -> None:
    (clause,) = filters(SignalQuery(suppression_id="SUP-12"))
    compiled = clause.compile(compile_kwargs={"literal_binds": True})
    assert str(compiled) == "signals.suppression_id = 'SUP-12'"
    assert filters(SignalQuery()) == []


def test_a_suppressed_signal_names_its_suppression() -> None:
    row = Signal(
        id=UUID("2d4f6a8c-0e1b-4d3f-a5c7-e9f1b3d5a7c9"),
        source_id="fortianalyzer",
        external_id="20261120-004711",
        kind=SignalKind.ALERT,
        severity=SignalSeverity.MEDIUM,
        title="tcp_port_scan from 198.51.100.110 (anomaly)",
        observed_at=NOW,
        received_at=NOW,
        entity_refs=[PRINTER_IP],
        ticket_id=None,
        disposition=SignalDisposition.SUPPRESSED,
        classification="internal",
        suppression_id="SUP-1",
    )
    signal = to_contract(row)
    assert signal.suppression_id == "SUP-1"
    assert signal.model_dump(mode="json", by_alias=True)["suppressionId"] == "SUP-1"
