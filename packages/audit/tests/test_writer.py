"""The outbox consumer, the append-only guarantees and tamper detection in PostgreSQL."""

import dataclasses
import threading
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Protocol
from uuid import uuid4

import pytest
from sqlalchemy import func, select, text
from sqlalchemy.exc import DBAPIError, ProgrammingError
from sqlalchemy.orm import Session

from vibesoar_audit.chain import BreakReason, Outcome, genesis_hash
from vibesoar_audit.reads import SensitiveResource, is_sensitive_ticket, read_event
from vibesoar_audit.settings import AuditSettings
from vibesoar_audit.writer import (
    Draft,
    append_all,
    append_direct,
    append_pending,
    draft_from_event,
    iter_records,
    verify_database,
)
from vibesoar_contracts.enums import Classification
from vibesoar_db.engine import sync_engine
from vibesoar_db.models import AuditRecord, OutboxEvent

type AddEvents = Callable[[int], list[OutboxEvent]]


class MakeEvent(Protocol):
    def __call__(
        self,
        *,
        event_type: str = ...,
        aggregate_type: str = ...,
        aggregate_id: str = ...,
        actor_id: str | None = ...,
        payload: dict[str, object] | None = ...,
    ) -> OutboxEvent: ...


type Tamper = Callable[[Session, str], None]


def stored(event: OutboxEvent) -> OutboxEvent:
    """Fill the columns the database would set, for tests without a database."""
    event.id = 1
    event.event_id = uuid4()
    event.occurred_at = datetime.now(UTC)
    return event


def rows(session: Session) -> list[AuditRecord]:
    return list(session.scalars(select(AuditRecord).order_by(AuditRecord.seq)))


def test_appends_one_gapless_chained_record_per_event(
    session: Session, add_events: AddEvents
) -> None:
    events = add_events(3)

    assert append_pending(session) == 3

    records = rows(session)
    assert [r.seq for r in records] == [1, 2, 3]
    assert records[0].prev_hash == genesis_hash(AuditSettings().chain_id)
    assert records[0].prev_hash != "0" * 64
    assert [r.prev_hash for r in records[1:]] == [r.hash for r in records[:-1]]
    assert [r.resource for r in records] == [f"ticket:{e.aggregate_id}" for e in events]
    assert verify_database(session).ok


def test_marks_events_so_each_yields_exactly_one_record(
    session: Session, add_events: AddEvents
) -> None:
    add_events(2)
    append_pending(session)
    assert append_pending(session) == 0
    add_events(1)
    assert append_pending(session) == 1

    pending = session.scalar(
        select(func.count())
        .select_from(OutboxEvent)
        .where(OutboxEvent.audit_processed_at.is_(None))
    )
    assert pending == 0
    assert [r.seq for r in rows(session)] == [1, 2, 3]


def test_append_all_drains_in_batches(session: Session, add_events: AddEvents) -> None:
    add_events(7)
    assert append_all(session, batch=3) == 7
    assert verify_database(session).checked == 7


def test_record_fields_come_from_the_event(session: Session, make_event: MakeEvent) -> None:
    event = make_event(
        event_type="firewall_rule.changed",
        aggregate_type="firewall_rule",
        aggregate_id="88",
        actor_id="mmuster",
        payload={"ruleId": 88, "audit": {"outcome": "denied", "sourceIp": "198.51.100.23"}},
    )
    session.add(event)
    session.flush()

    append_pending(session)

    record = rows(session)[0]
    assert record.actor_id == "mmuster"
    assert record.action == "firewall_rule.changed"
    assert record.resource == "firewall_rule:88"
    assert record.outcome == "denied"
    assert str(record.source_ip) == "198.51.100.23"
    assert record.details["eventId"] == str(event.event_id)
    assert record.details["payload"] == {"ruleId": 88}


@pytest.mark.parametrize(
    "meta",
    [{"outcome": "approved", "sourceIp": "203.0.113.0/24"}, "denied", {"sourceIp": 7}],
)
def test_invalid_audit_metadata_falls_back_safely(make_event: MakeEvent, meta: object) -> None:
    draft = draft_from_event(stored(make_event(payload={"audit": meta})))
    assert draft.outcome is Outcome.SUCCESS
    assert draft.source_ip is None
    assert draft.details["payload"] == {}


def test_long_identifiers_are_cut_and_flagged(make_event: MakeEvent) -> None:
    event = make_event(aggregate_type="t" * 40, aggregate_id="x" * 256, actor_id="a" * 70)
    draft = draft_from_event(stored(event))
    assert len(draft.resource) == 256
    assert draft.actor_id == "a" * 64
    assert draft.details["aggregateId"] == "x" * 256
    assert draft.details["truncated"] == ["actorId", "resource"]


def test_short_identifiers_are_not_flagged(make_event: MakeEvent) -> None:
    assert "truncated" not in draft_from_event(stored(make_event())).details


def test_cid_and_secrets_never_reach_the_payload(make_event: MakeEvent) -> None:
    event = make_event(
        payload={
            "toState": "contained",
            "textMd": "Client Hans Muster, CH93 0000 0000 0000 0000 0",
            "previousTextMd": "old text",
            "descriptionMd": "x",
            "nested": {"password": "hunter2", "ok": 1, "items": [{"accessToken": "t", "n": 2}]},
            "clientSecret": "s",
            "Authorization": "Bearer x",
            "cid": "x",
        }
    )
    draft = draft_from_event(stored(event))
    assert draft.details["payload"] == {
        "toState": "contained",
        "nested": {"ok": 1, "items": [{"n": 2}]},
    }
    assert draft.details["droppedKeys"] == 8
    assert draft.details["droppedKeyPaths"] == [
        "textMd",
        "previousTextMd",
        "descriptionMd",
        "nested.password",
        "nested.items[].accessToken",
        "clientSecret",
        "Authorization",
        "cid",
    ]
    assert "Hans Muster" not in str(draft.details)


def test_clean_payload_has_no_drop_report(make_event: MakeEvent) -> None:
    details = draft_from_event(stored(make_event(payload={"toState": "contained"}))).details
    assert "droppedKeys" not in details
    assert details["payload"] == {"toState": "contained"}


def test_direct_append_chains_onto_the_head(session: Session, add_events: AddEvents) -> None:
    add_events(2)
    append_pending(session)
    draft = Draft(
        actor_id="os:operator",
        action="audit_log.verified",
        resource="audit_log:audit_log",
        outcome=Outcome.SUCCESS,
        source_ip=None,
        details={"tool": "vs-audit"},
    )
    record = append_direct(session, draft)
    assert record.fields.seq == 3
    assert verify_database(session).checked == 3


def test_malformed_row_is_a_broken_link_not_a_crash(
    session: Session, add_events: AddEvents, tamper: Tamper
) -> None:
    add_events(3)
    append_pending(session)
    tamper(session, "UPDATE audit_log SET details = '[]'::jsonb WHERE seq = 2")

    result = verify_database(session)

    assert result.broken is not None
    assert (result.broken.seq, result.broken.reason) == (2, BreakReason.MALFORMED)


def test_writer_runs_as_audit_append_and_restores_the_role(
    session: Session, add_events: AddEvents
) -> None:
    before = session.scalar(select(func.current_user()))
    add_events(1)
    append_pending(session, role="audit_append")
    assert session.scalar(select(func.current_user())) == before


def test_writer_really_switches_role(session: Session, add_events: AddEvents) -> None:
    """``app_rw`` sees the event in system scope but may not insert into audit_log, so the
    role must be in effect."""
    add_events(1)
    session.execute(text("SELECT set_config('vibesoar.system_scope', 'on', true)"))
    with pytest.raises(ProgrammingError, match="permission denied"):
        append_pending(session, role="app_rw")


def test_roles_without_an_outbox_policy_see_no_events(
    session: Session, add_events: AddEvents
) -> None:
    """FORCE ROW LEVEL SECURITY (0010): ``readonly`` has no outbox policy, so it finds no
    pending event; the bootstrap superuser would have found one."""
    add_events(1)
    assert append_pending(session, role="readonly") == 0
    assert append_pending(session) == 1


def test_unflushed_changes_of_the_caller_are_written_with_the_caller_role(
    session: Session, make_event: MakeEvent
) -> None:
    """The event is not flushed; ``audit_append`` may not insert into the outbox."""
    session.add(make_event())
    assert append_pending(session) == 1


def test_read_events_become_audit_records_but_never_activity(session: Session) -> None:
    event = read_event(
        resource_type=SensitiveResource.ACCESS_SESSION,
        resource_id="5f0c8f7e-0000-4000-8000-000000000001",
        actor_id="auditor1",
        source_ip="198.51.100.9",
    )
    session.add(event)
    session.flush()
    assert event.activity_processed_at is not None

    append_pending(session)

    record = rows(session)[0]
    assert record.action == "access_session.read"
    assert record.resource == "access_session:5f0c8f7e-0000-4000-8000-000000000001"
    assert str(record.source_ip) == "198.51.100.9"
    assert record.outcome == "success"


def test_signal_reads_become_signal_records(session: Session) -> None:
    session.add(
        read_event(
            resource_type=SensitiveResource.SIGNAL,
            resource_id="2d4f6a8c-0e1b-4d3f-a5c7-e9f1b3d5a7c9",
            actor_id="skaufmann",
            details={"classification": "cid", "sourceId": "dlp-gateway"},
        )
    )
    session.flush()
    append_pending(session)
    record = rows(session)[0]
    assert record.action == "signal.read"
    assert record.resource == "signal:2d4f6a8c-0e1b-4d3f-a5c7-e9f1b3d5a7c9"


def test_read_event_drops_invalid_source_ip() -> None:
    event = read_event(
        resource_type=SensitiveResource.SECRET_REF, resource_id="x", actor_id=None, source_ip="x"
    )
    assert event.payload["audit"] == {"outcome": "success"}


@pytest.mark.parametrize(
    ("classification", "sensitive"),
    [
        (Classification.CID, True),
        (Classification.CONFIDENTIAL, False),
        (Classification.INTERNAL, False),
    ],
)
def test_only_cid_tickets_are_sensitive(classification: Classification, sensitive: bool) -> None:
    assert is_sensitive_ticket(classification) is sensitive


def test_iter_records_honours_the_range(session: Session, add_events: AddEvents) -> None:
    add_events(5)
    append_pending(session)
    assert [r.fields.seq for r in iter_records(session, from_seq=2, to_seq=4)] == [2, 3, 4]


@pytest.mark.parametrize(
    "statement",
    ["UPDATE audit_log SET actor_id = 'mallory'", "DELETE FROM audit_log", "TRUNCATE audit_log"],
)
@pytest.mark.parametrize("role", [None, "audit_append", "app_rw"])
def test_nobody_can_change_records(
    session: Session, add_events: AddEvents, statement: str, role: str | None
) -> None:
    """NFR-06: nobody can edit the trail."""
    add_events(1)
    append_pending(session)
    if role is not None:
        session.execute(text(f"SET LOCAL ROLE {role}"))
    with pytest.raises(DBAPIError, match=r"append-only|permission denied"):
        session.execute(text(statement))


def test_changed_row_is_reported_as_first_broken_link(
    session: Session, add_events: AddEvents, tamper: Tamper
) -> None:
    add_events(4)
    append_pending(session)
    tamper(session, "UPDATE audit_log SET outcome = 'denied' WHERE seq = 2")

    result = verify_database(session)

    assert result.broken is not None
    assert (result.broken.seq, result.broken.reason) == (2, BreakReason.HASH_MISMATCH)
    assert result.head_seq == 1


def test_overwritten_hash_is_detected(
    session: Session, add_events: AddEvents, tamper: Tamper
) -> None:
    add_events(4)
    append_pending(session)
    tamper(session, "UPDATE audit_log SET hash = repeat('e', 64) WHERE seq = 3")

    result = verify_database(session)

    assert result.broken is not None
    assert (result.broken.seq, result.broken.reason) == (3, BreakReason.HASH_MISMATCH)


def test_row_with_recomputed_hash_breaks_the_next_link(
    session: Session, add_events: AddEvents, tamper: Tamper
) -> None:
    """An attacker who rewrites a record and its hash still breaks the successor's link."""
    add_events(4)
    append_pending(session)
    original = next(iter_records(session, from_seq=2, to_seq=2))
    forged = dataclasses.replace(original.fields, actor_id="mallory").compute_hash()
    tamper(
        session,
        f"UPDATE audit_log SET actor_id = 'mallory', hash = '{forged}' WHERE seq = 2",  # noqa: S608 - hex digest
    )

    result = verify_database(session)

    assert result.broken is not None
    assert (result.broken.seq, result.broken.reason) == (3, BreakReason.PREV_HASH_MISMATCH)
    assert result.broken.expected == forged
    assert result.broken.found == original.hash


def test_deleted_row_is_a_gap(session: Session, add_events: AddEvents, tamper: Tamper) -> None:
    add_events(4)
    append_pending(session)
    tamper(session, "DELETE FROM audit_log WHERE seq = 2")

    result = verify_database(session)

    assert result.broken is not None
    assert (result.broken.seq, result.broken.reason) == (3, BreakReason.SEQ_GAP)


def test_concurrent_writers_keep_the_chain_gapless(fresh_database_url: str) -> None:
    engine = sync_engine(fresh_database_url)
    try:
        writers, events_each = 4, 15
        barrier = threading.Barrier(writers)
        errors: list[BaseException] = []

        def work(index: int) -> None:
            try:
                barrier.wait()
                for i in range(events_each):
                    with Session(engine) as s, s.begin():
                        s.add(
                            OutboxEvent(
                                event_type="ticket.updated",
                                aggregate_type="ticket",
                                aggregate_id=f"SEC-INC-{50000 + index * 100 + i}",
                                actor_id=f"writer{index}",
                                payload={},
                            )
                        )
                    with Session(engine) as s, s.begin():
                        append_pending(s, limit=3)
            except BaseException as error:
                errors.append(error)

        threads = [threading.Thread(target=work, args=(n,)) for n in range(writers)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        assert errors == []
        with Session(engine) as s, s.begin():
            append_all(s)
            result = verify_database(s)
        assert result.ok
        assert result.checked == writers * events_each
    finally:
        engine.dispose()
