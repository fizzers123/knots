"""A case follows its trigger upward, and its investigator can raise it (AN-054, ADR 0029 IR1).

AN-047 put the floor at the opening: a case is never classified below its trigger. This
module keeps it afterwards, upward only.

- **The trigger rises** (:func:`raise_cases_of`). ``tickets.mutations.update`` is the only
  path that raises an incident's classification (``ticket.reclassify``; no route decides a
  reclassification, and a breach's raise is a ``data_breach``, never a trigger). After it
  raised the incident, in the same transaction, it calls this function: every case (open,
  closed or deleted) whose trigger is that incident and which sits below the new level
  rises to it. KNOTS writes it, in system scope (``system_writes``), as the other writes of
  this module: the closed door stays shut, since no generic ticket route reaches a case and
  nothing here is a route. A raise therefore never commits without its cases, and a
  failure on a case rolls back the incident's raise too.
- **The investigator raises** (:func:`raise_case`, ``raiseInsiderCaseClassification``): a
  person who works the case (``can(ticket.transition)`` on it: its owning team) and is
  cleared for the new level on an insider case (``type_cleared_for``: ``cid`` needs a
  ``cid``-cleared person), with a note, for a case of any trigger kind, not on a case the
  retention sweep deleted (404, as its comments). No four-eyes: a raise only protects (as
  a ticket's upgrade). Never lower, never sideways: 422 ``classification_not_raised``.
- **Never lower.** A trigger that falls changes no case; nothing here lowers anything, and
  the database refuses an unapproved lowering (migration 0005).

**Who loses sight.** The case's readers without clearance for the new level read it masked
from then on (the serializer asks ``type_cleared_for``). In the same transaction, every
approved reveal whose requester or any named reader is not cleared for the new level ends
(``expired``, one ``insider.reveal_expired`` event each, reason ``classification_raised``):
a reveal cannot drop one reader, so it ends for all, and the cleared ones ask again. An
assignee not cleared for it is unassigned (recorded in the raise's event). Watchers stay.
A person the directory no longer knows (inactive, unknown) counts as not cleared.

**Events.** One ``insider.case_raised`` per case (one audit record and one system note):
the levels, the source, the trigger's id or the person, the time, the note's SHA-256 only,
never its text; the note's sentence names the levels and the trigger only. It is not a
system kind (``outbox_system_kind``): the API emits it in the raising person's request.
The record of each raise is ``insider_case_raises`` (migration 0062), which the case page
shows (``InsiderCase.classificationRaises``).
"""

from datetime import datetime
from typing import Final

from pydantic import JsonValue
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.insider_cases import events, records
from vibesoar_api.insider_cases.records import Case, not_found
from vibesoar_api.insider_cases.service import (
    _JUSTIFICATION,
    _answer,
    _case,
    _forbidden,
    _not_deleted,
    _serializer,
    _stored,
    directory_principal,
)
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.principal import Principal
from vibesoar_contracts.enums import Classification, ErrorCode, TicketType
from vibesoar_contracts.insider import InsiderCase, InsiderCaseRaiseCreate, InsiderRaiseSource
from vibesoar_db.models import InsiderCaseRaise, InsiderCaseRecord, InsiderReveal
from vibesoar_db.models import Ticket as TicketRow
from vibesoar_db.rls import system_writes
from vibesoar_policy import Action, can
from vibesoar_policy.classification import rank, type_cleared_for
from vibesoar_policy.model import Decision, Reason, deny

ENDED_BY_RAISE: Final = "classification_raised"
"""``insider.reveal_expired``'s reason when a raise ends a reveal."""


async def _cleared(session: AsyncSession, user_id: str, level: Classification) -> bool:
    """Is ``user_id``, as the directory knows them now, cleared for ``level`` on an
    insider case? Unknown or inactive: no."""
    person = await directory_principal(session, user_id)
    return person is not None and type_cleared_for(person, level, TicketType.INSIDER_CASE)


async def _lock(session: AsyncSession, case_id: str, now: datetime) -> Case:
    """``FOR UPDATE`` on the case's ticket (two raises of one case run one after the
    other), then the case as it is now."""
    async with system_writes(session):
        await session.execute(select(TicketRow.id).where(TicketRow.id == case_id).with_for_update())
    case = await records.load(session, case_id, now)
    if case is None:
        raise not_found()
    return case


async def _apply(
    session: AsyncSession,
    case: Case,
    level: Classification,
    now: datetime,
    *,
    source: InsiderRaiseSource,
    actor_id: str | None,
    raised_by: str,
    trigger_id: str | None = None,
    note: str | None = None,
) -> None:
    """Raise ``case`` to ``level`` (the caller checked it is above): the row, the record,
    the reveals and assignee who lose sight, and the events. A reveal ends as a closure ends
    it: by its status, never by its window."""
    ticket = case.ticket
    previous = ticket.classification
    cleared: dict[str, bool] = {}

    async def is_cleared(user_id: str) -> bool:
        if user_id not in cleared:
            async with system_writes(session):
                cleared[user_id] = await _cleared(session, user_id, level)
        return cleared[user_id]

    ended: list[InsiderReveal] = []
    for reveal in case.reveals:
        if reveal.status != "approved":
            continue
        for party in (reveal.requested_by, *reveal.readers):
            if not await is_cleared(party):
                ended.append(reveal)
                break
    unassigned = ticket.assignee_id
    if unassigned is not None and await is_cleared(unassigned):
        unassigned = None
    async with system_writes(session):
        row = await session.scalar(select(TicketRow).where(TicketRow.id == ticket.id))
        assert row is not None  # noqa: S101 - locked above
        row.classification = level
        row.updated_at = now
        if unassigned is not None:
            row.assignee_id = None
        raise_row = InsiderCaseRaise(
            case_id=ticket.id,
            source=source.value,
            from_classification=previous.value,
            to_classification=level.value,
            trigger_ticket_id=trigger_id,
            raised_by=None if source is InsiderRaiseSource.TRIGGER else raised_by,
            raised_at=now,
            note=note,
        )
        session.add(raise_row)
        for reveal in ended:
            reveal.status = "expired"
        await session.flush()
    payload: dict[str, JsonValue] = {
        "raiseId": str(raise_row.id),
        "source": source.value,
        "fromClassification": previous.value,
        "toClassification": level.value,
        "triggerTicketId": trigger_id,
        "raisedBy": raised_by,
        "noteSha256": None if note is None else events.sha256(note),
        "revealsEnded": [str(r.id) for r in ended],
        "previousAssigneeId": unassigned,
    }
    words = f"from {previous.value} to {level.value}"
    if trigger_id is not None:
        words += f", as its trigger {trigger_id} rose"
    await events.emit_on_case(
        session, events.CASE_RAISED, ticket.id, actor_id, payload, object_text=words
    )
    for reveal in ended:
        await events.emit_on_case(
            session,
            events.REVEAL_EXPIRED,
            ticket.id,
            None,
            {
                "revealId": str(reveal.id),
                "reason": ENDED_BY_RAISE,
                "classification": level.value,
            },
            object_text="the subject, as the case's classification rose",
        )


async def raise_cases_of(
    session: AsyncSession,
    trigger_id: str,
    level: Classification,
    *,
    raised_by: str,
    now: datetime,
) -> list[str]:
    """Every case whose trigger is the incident ``trigger_id`` and which sits below
    ``level`` rises to it, in the caller's transaction. ``raised_by`` raised the incident;
    the events' actor is KNOTS. Returns the raised cases' ids, in order."""
    async with system_writes(session):
        case_ids = list(
            await session.scalars(
                select(InsiderCaseRecord.ticket_id)
                .where(InsiderCaseRecord.trigger_ticket_id == trigger_id)
                .order_by(InsiderCaseRecord.ticket_id)
            )
        )
    raised: list[str] = []
    for case_id in case_ids:
        case = await _lock(session, case_id, now)
        if rank(level) <= rank(case.ticket.classification):
            continue
        await _apply(
            session,
            case,
            level,
            now,
            source=InsiderRaiseSource.TRIGGER,
            actor_id=None,
            raised_by=raised_by,
            trigger_id=trigger_id,
        )
        raised.append(case_id)
    return raised


def may_raise(principal: Principal, case: Case, level: Classification, now: datetime) -> Decision:
    """A person who works the case (its owning team), cleared for ``level`` on a case."""
    decision = can(principal, Action.TICKET_TRANSITION, case.resource(now))
    if not decision:
        return decision
    if not type_cleared_for(principal, level, TicketType.INSIDER_CASE):
        return deny(Reason.CLASSIFICATION)
    return decision


async def raise_case(
    session: AsyncSession,
    principal: Principal,
    case_id: str,
    body: InsiderCaseRaiseCreate,
    now: datetime,
) -> InsiderCase:
    """``raiseInsiderCaseClassification``: upward only, with a note.

    Whoever reads no case gets the 404 first. A deleted case is refused: a note written
    after the retention sweep would never be erased.
    """
    await _case(session, principal, case_id, now)
    case = await _lock(session, case_id, now)
    _not_deleted(case)
    decision = may_raise(principal, case, body.classification, now)
    if not decision:
        raise _forbidden(decision)
    if rank(body.classification) <= rank(case.ticket.classification):
        raise ApiError(
            422,
            ErrorCode.VALIDATION_FAILED,
            "A case's classification is only ever raised",
            {
                "reason": "classification_not_raised",
                "field": "classification",
                "classification": case.ticket.classification.value,
            },
        )
    serializer = await _serializer(session, case)
    note = _stored(_JUSTIFICATION, serializer.text(body.note), "note")
    await _apply(
        session,
        case,
        body.classification,
        now,
        source=InsiderRaiseSource.INVESTIGATOR,
        actor_id=principal.user_id,
        raised_by=principal.user_id,
        note=note,
    )
    return await _answer(session, principal, case_id, now)
