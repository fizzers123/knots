"""Insider risk cases (ADR 0029 IR1 to IR6, IR10): opening from a trigger, the workflow,
comments, reveals, collection requests, extensions, and the reads.

**Who** is ``vibesoar_policy``'s: ``insider.read_level`` for every read (``none`` is 404,
the answer of a case that does not exist, so nobody learns that a case exists from a
refusal), ``insider.may_open_case`` and ``opening_floors`` for the opening,
``may_request`` and ``may_decide_case_step`` for the steps, ``can`` with
``ticket.transition`` and ``ticket.comment`` for the owning team's work. The ``insider``
version (``InsiderDep``) decides the floors and time limits; every mutating route reads it.

**Refusals** carry their reason in ``details.reason`` (and ``details.floor`` for a floor
of ADR 0029): 403 for the policy's, 422 for a floor or ceiling (``reasons`` lists every
code that refused), 409 for the case's state (``case_not_open``, ``case_not_investigating``,
``case_not_referred``, ``case_closed``, ``review_overdue``, ``legal_approval_missing``,
``legal_approval_not_required``, ``legal_approval_given``, ``request_pending``,
``request_decided``), 404 for what the caller may not see.

**Writes** run in system scope (``system_writes``), after the policy allowed: HR and Legal
decide steps of cases above their clearance. Every mutating call is one event (one audit
record and one activity entry, ``events``). Every free text is pseudonymised before it is
stored, and again when it is read (``pseudonyms``).
"""

import base64
import binascii
import hashlib
import re
from collections.abc import Sequence
from dataclasses import replace
from datetime import datetime, timedelta
from typing import Final
from uuid import UUID, uuid4

from fastapi import Request, Response
from pydantic import JsonValue, TypeAdapter, ValidationError
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.config.settings import ConfigApiSettings, owner_for
from vibesoar_api.insider_cases import events, files, records, views
from vibesoar_api.insider_cases.pseudonyms import (
    Pseudonymiser,
    directory_subject,
    earlier_cases,
    pseudonymiser,
)
from vibesoar_api.insider_cases.records import Case, not_found
from vibesoar_api.insider_cases.subject_key import SubjectKeys
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.events import emit
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.tickets import service as tickets_service
from vibesoar_api.tickets.mutations import ensure_caller
from vibesoar_contracts.activity import AttachmentKind, AttachmentRefusal, AttachmentScanStatus
from vibesoar_contracts.breaches import PlainLine
from vibesoar_contracts.common import Page
from vibesoar_contracts.config import ConfigDomainId, Justification
from vibesoar_contracts.enums import (
    ActivityKind,
    ApprovalDecision,
    ApprovalSubjectType,
    Classification,
    ErrorCode,
    Priority,
    Role,
    TicketType,
)
from vibesoar_contracts.insider import (
    TICKET_TRIGGERS,
    CaseDecision,
    CaseSubject,
    CollectionRequest,
    CollectionRequestCreate,
    InsiderActivityEntry,
    InsiderActivityQuery,
    InsiderCase,
    InsiderCaseCreate,
    InsiderCaseEvidence,
    InsiderClosure,
    InsiderCommentCreate,
    InsiderExtension,
    InsiderExtensionCreate,
    InsiderOutcomeKind,
    InsiderReferral,
    InsiderTriggerKind,
    RevealDecision,
    RevealRequest,
    RevealRequestCreate,
    StartApproval,
    StartApprovalDecision,
    SubjectPseudonym,
    TicketStub,
)
from vibesoar_contracts.tickets import INSIDER_CASE_TITLE
from vibesoar_contracts.workflows import workflow_for
from vibesoar_db.models import (
    ActivityEntry,
    BronzeEvidence,
    CommentAttachment,
    ContextSection,
    Entity,
    GroupMember,
    InsiderCaseRecord,
    InsiderCollection,
    InsiderReveal,
    InsiderStartApproval,
    Signal,
    TicketTag,
    User,
    ticket_number_seq,
)
from vibesoar_db.models import Approval as ApprovalRow
from vibesoar_db.models import (
    InsiderExtension as ExtensionRow,
)
from vibesoar_db.models import LegalHold as HoldRow
from vibesoar_db.models import LegalHoldObject as HoldObjectRow
from vibesoar_db.models import Ticket as TicketRow
from vibesoar_db.rls import system_writes
from vibesoar_policy import Action, can
from vibesoar_policy.classification import CASE_ROLES, rank, type_cleared_for
from vibesoar_policy.config.insider.compiled import CompiledInsider
from vibesoar_policy.config.insider.floors import (
    POLICY_FLOORS,
    FloorRefusal,
    OpeningFacts,
    collection_floors,
    extension_floors,
    floor_codes,
    opening_floors,
    retention_due,
    reveal_floors,
    review_at,
)
from vibesoar_policy.four_eyes import ApprovalStatus, next_step, status
from vibesoar_policy.insider import (
    case_requirement,
    may_decide_case_step,
    may_name_reader,
    may_open_case,
    may_request,
    read_level,
)
from vibesoar_policy.model import (
    ApprovalRecord,
    Decision,
    InsiderReadLevel,
    Reason,
    Resource,
    ResourceKind,
)
from vibesoar_policy.policy_set import InsiderStep

CASE_LEVELS: Final = frozenset({InsiderReadLevel.CASE, InsiderReadLevel.IDENTITY})
STUB_LEVELS: Final = frozenset({InsiderReadLevel.STUB, *CASE_LEVELS})
DLP_SOURCES: Final = frozenset({"dlp-gateway"})
UEBA_SOURCES: Final = frozenset({"ueba"})
TESTING_TAG: Final = "testing"
AUTOMATION_ACTORS: Final = frozenset({"vibesoar", "knots", "system"})
_AUTOMATION = re.compile(r"^(svc|automation|playbook|flow|detection|schedule)[-_:.]")
MIN_INVESTIGATORS: Final = frozenset({Role.ANALYST_L2, Role.INCIDENT_RESPONDER, Role.SOC_LEAD})
_JUSTIFICATION: TypeAdapter[str] = TypeAdapter(Justification)
_LINE: TypeAdapter[str] = TypeAdapter(PlainLine)
CASE_PRIORITY: Final = Priority.MEDIUM
"""An insider case has a priority column like every ticket; the stub never shows it."""


def _conflict(reason: str, message: str = "Not possible in the case's state") -> ApiError:
    return ApiError(409, ErrorCode.CONFLICT, message, {"reason": reason})


def _forbidden(decision: Decision) -> ApiError:
    if decision.reason is Reason.CASE_CLOSED:
        return _conflict("case_closed", "The case is closed")
    details: dict[str, JsonValue] = {"reason": decision.reason.value}
    floor = POLICY_FLOORS.get(decision.reason)
    if floor is not None:
        details["floor"] = floor.value
    return ApiError(403, ErrorCode.FORBIDDEN, "Not permitted", details)


def _floors(refusals: Sequence[FloorRefusal]) -> ApiError:
    first = refusals[0]
    return ApiError(
        422,
        ErrorCode.VALIDATION_FAILED,
        "Refused by a guardrail of insider cases",
        {
            "reason": first.reason.value,
            "floor": first.floor.value,
            "reasons": list(floor_codes(refusals)),
        },
    )


def _invalid(reason: str, field: str) -> ApiError:
    return ApiError(
        422, ErrorCode.VALIDATION_FAILED, "Invalid request", {"reason": reason, "field": field}
    )


def _stored(adapter: TypeAdapter[str], value: str, field: str) -> str:
    """A pseudonymised text must still be what the contract and the database accept."""
    try:
        return adapter.validate_python(value)
    except ValidationError as error:
        raise _invalid("pseudonymised_text_invalid", field) from error


def opened_by_person(principal: Principal) -> bool:
    """IRG2: no automation, playbook, decision flow, detection rule or schedule opens a
    case. KNOTS' own actors and service accounts are never a person."""
    login = principal.user_id.casefold()
    return login not in AUTOMATION_ACTORS and _AUTOMATION.match(login) is None


async def _case(
    session: AsyncSession,
    principal: Principal,
    ticket_id: str,
    now: datetime,
    *,
    levels: frozenset[InsiderReadLevel] = CASE_LEVELS,
    for_update: bool = False,
) -> tuple[Case, InsiderReadLevel]:
    case = await records.load(session, ticket_id, now, for_update=for_update)
    if case is None:
        raise not_found()
    level = read_level(principal, case.resource(now))
    if level not in levels:
        raise not_found()
    return case, level


def _not_deleted(case: Case) -> None:
    if case.record.deleted_at is not None:
        raise not_found()


async def _serializer(session: AsyncSession, case: Case) -> Pseudonymiser:
    near = [case.ticket.id]
    if case.record.trigger_ticket_id is not None:
        near.append(case.record.trigger_ticket_id)
    async with system_writes(session):
        return await pseudonymiser(session, case.ticket.id, case.pseudonym, near)


async def _view(
    session: AsyncSession, principal: Principal, case: Case, level: InsiderReadLevel
) -> views.View:
    """At the identity level the stored text as it is, but a file always by its
    pseudonymised name (AN-061)."""
    cleared = type_cleared_for(principal, case.ticket.classification, TicketType.INSIDER_CASE)
    decides = bool(frozenset(principal.roles) & CASE_ROLES)
    serializer = await _serializer(session, case)
    if level is InsiderReadLevel.IDENTITY:
        return views.View(case, None, cleared=cleared, decides=decides, labels=serializer)
    return views.View(case, serializer, cleared=cleared, decides=decides)


def _works(principal: Principal, case: Case, action: Action, now: datetime) -> None:
    decision = can(principal, action, case.resource(now))
    if not decision:
        raise _forbidden(decision)


async def _holds(session: AsyncSession, case_id: str) -> list[str]:
    async with system_writes(session):
        rows = await session.scalars(
            select(HoldRow.id)
            .join(HoldObjectRow, HoldObjectRow.hold_id == HoldRow.id)
            .where(
                HoldObjectRow.object_kind == "ticket",
                HoldObjectRow.object_id == case_id,
                HoldRow.status != "released",
            )
            .order_by(HoldRow.ordered_at, HoldRow.id)
        )
        return list(dict.fromkeys(rows))


async def _earlier(
    session: AsyncSession, principal: Principal, case: Case, now: datetime
) -> list[str]:
    """Only the owning team learns of earlier cases (IR4), never another reader."""
    if not case.linked or not can(principal, Action.INSIDER_REVEAL_REQUEST, case.resource(now)):
        return []
    async with system_writes(session):
        return (await earlier_cases(session, case.ticket.id))[:50]


async def _answer(
    session: AsyncSession,
    principal: Principal,
    case_id: str,
    now: datetime,
    *,
    opener: bool = False,
) -> InsiderCase:
    """The case as the caller now sees it (after a write: no read audit). The opener of
    the moment gets the case they opened, pseudonymised, even when they read no more of it
    afterwards (a ``hr_case_officer`` or ``legal_counsel`` who opened it)."""
    if opener:
        found = await records.load(session, case_id, now)
        if found is None:
            raise not_found()
        case, level = found, InsiderReadLevel.CASE
    else:
        case, level = await _case(session, principal, case_id, now)
    view = await _view(session, principal, case, level)
    return views.insider_case(
        view,
        now,
        user_id=principal.user_id,
        earlier=await _earlier(session, principal, case, now),
        holds=await _holds(session, case_id),
        file_reads=await files.reads(session, case_id),
    )


async def legal_entity_of(
    session: AsyncSession, compiled: CompiledInsider, entity_id: str
) -> str | None:
    """IRG8: the subject's legal entity from the directory: the user entity's
    ``legalEntityId`` attribute, else its ``company`` matched to the name of a legal entity
    the version lists. Two that disagree, or none: ``None`` (refused)."""
    entity = await session.scalar(select(Entity).where(Entity.id == entity_id))
    if entity is None:
        return None
    attributes = entity.attributes
    named = attributes.get("legalEntityId")
    company = attributes.get("company")
    by_company = None
    if isinstance(company, str):
        for slug, document in compiled.guardrails.legal_entities.items():
            if document.name.casefold() == company.strip().casefold():
                by_company = slug
    if isinstance(named, str):
        return named if by_company in {None, named} else None
    return by_company


async def directory_principal(session: AsyncSession, user_id: str) -> Principal | None:
    """A named reader as the directory cache knows them (roles, teams, clearance)."""
    user = await session.scalar(select(User).where(User.id == user_id, User.active.is_(True)))
    if user is None:
        return None
    groups = await session.scalars(
        select(GroupMember.group_id).where(GroupMember.user_id == user_id)
    )
    roles = frozenset(Role(r) for r in user.roles if r in {x.value for x in Role})
    return Principal(
        user_id=user.id,
        display_name=user.display_name,
        roles=roles,
        group_ids=frozenset(groups),
        max_classification=user.clearance or Classification.INTERNAL,
    )


async def _trigger_facts(
    session: AsyncSession, trigger_id: str
) -> tuple[frozenset[str], bool, bool, bool]:
    """``(user entities, from UEBA, tagged testing, from DLP)`` of an incident trigger:
    its signals' and activity's entity references (IRG4), whether it came from UEBA alone
    (IRG1), whether it is tagged ``testing`` (IRG5), whether a DLP source saw it (IR2)."""
    ticket = await session.scalar(select(TicketRow).where(TicketRow.id == trigger_id))
    if ticket is None:
        return frozenset(), False, False, False
    signals = list(
        await session.execute(
            select(Signal.source_id, Signal.entity_refs).where(Signal.ticket_id == trigger_id)
        )
    )
    entities: set[str] = set()
    for _source, refs in signals:
        entities.update(r for r in refs if isinstance(r, str) and r.startswith("user:"))
    entities.update(
        r
        for r in await session.scalars(
            select(ActivityEntry.entity_ref).where(
                ActivityEntry.ticket_id == trigger_id, ActivityEntry.entity_ref.like("user:%")
            )
        )
        if r is not None
    )
    sources = {s for s, _ in signals}
    from_ueba = (
        (ticket.source is not None and ticket.source in UEBA_SOURCES)
        or names_ueba_title(ticket.title)
        or (bool(sources) and sources <= UEBA_SOURCES)
    )
    tags = set(
        await session.scalars(select(TicketTag.tag_id).where(TicketTag.ticket_id == trigger_id))
    )
    dlp = bool(sources & DLP_SOURCES) or (ticket.source in DLP_SOURCES)
    return frozenset(entities), from_ueba, TESTING_TAG in tags, dlp


UEBA_CASE_TITLES: Final = ("UEBA risk: ", "UEBA alert risk (")
"""How ``openUserRiskCase`` titles the incidents it opens from a score
(``vibesoar_api.ueba_risk.case.case_title``)."""


def names_ueba_title(title: str) -> bool:
    """An incident ``openUserRiskCase`` opened from a UEBA score (IRG1). A title that only
    mentions UEBA (the demo's "DLP and UEBA: ...") is not one: its DLP signal is the
    trigger, the score is context."""
    return title.startswith(UEBA_CASE_TITLES)


FLOOR_IR1: Final = "IR1"
"""ADR 0029 IR1: a case is at least ``confidential``, and never below its trigger
(AN-047)."""


async def trigger_classification(
    session: AsyncSession, body: InsiderCaseCreate
) -> Classification | None:
    """The trigger's classification, the floor of the case (AN-047), or ``None`` when it
    cannot be found (refused, fail closed):

    - ``dlp_incident``, ``security_incident``: the incident's own, read in system scope
      (whether the opener reads it is the policy's, IRG5); a missing incident is ``None``;
    - ``hr_referral``, ``whistleblowing_report``, ``legal_request``: KNOTS holds nothing
      of the report (its text stays with HR, the whistleblowing system or Legal, and a
      whistleblowing case's start approval, AN-044, comes after the opening and carries no
      classification), so the opener's declaration ``triggerClassification`` counts;
      none is ``None``.

    The incident's row is read ``FOR SHARE`` (AN-054): a raise of the incident that runs at
    the same time waits for the opening to commit, then raises the new case too, or the
    opening waits for the raise and reads the new level."""
    if body.trigger.kind not in TICKET_TRIGGERS:
        return body.trigger_classification
    async with system_writes(session):
        found: Classification | None = await session.scalar(
            select(TicketRow.classification)
            .where(TicketRow.id == body.trigger.reference)
            .with_for_update(read=True)
        )
    return found


def case_classification(body: InsiderCaseCreate, floor: Classification | None) -> Classification:
    """The new case's classification: the one the opener gave, else the trigger's, at
    least ``confidential``. A case from a ``cid`` trigger is ``cid`` unless the opener
    asked for less, which :func:`_at_or_above_trigger` refuses."""
    if "classification" in body.model_fields_set or floor is None:
        return body.classification
    return max(Classification.CONFIDENTIAL, floor, key=rank)


def _at_or_above_trigger(classification: Classification, floor: Classification | None) -> None:
    """422 ``trigger_classification_unknown`` without a floor, 422
    ``classification_below_trigger`` below it (AN-047, ADR 0029 IR1)."""
    if floor is None:
        raise ApiError(
            422,
            ErrorCode.VALIDATION_FAILED,
            "The trigger's classification is unknown",
            {
                "reason": "trigger_classification_unknown",
                "floor": FLOOR_IR1,
                "reasons": ["trigger_classification_unknown"],
            },
        )
    if rank(classification) < rank(floor):
        raise ApiError(
            422,
            ErrorCode.VALIDATION_FAILED,
            "A case is never classified below its trigger",
            {
                "reason": "classification_below_trigger",
                "floor": FLOOR_IR1,
                "reasons": ["classification_below_trigger"],
                "triggerClassification": floor.value,
            },
        )


async def open_case(
    session: AsyncSession,
    principal: Principal,
    body: InsiderCaseCreate,
    now: datetime,
    insider: CompiledInsider,
    keys: SubjectKeys,
    *,
    by_person: bool | None = None,
) -> InsiderCase:
    person = opened_by_person(principal) if by_person is None else by_person
    trigger = body.trigger
    ticket_trigger = trigger.kind in TICKET_TRIGGERS
    trigger_resource: Resource | None = None
    if ticket_trigger:
        loaded = await tickets_service.load(session, trigger.reference, now)
        if loaded is not None and tickets_service.readable(principal, loaded):
            trigger_resource = loaded.resource
    floor = await trigger_classification(session, body)
    classification = case_classification(body, floor)
    new = Resource(
        kind=ResourceKind.TICKET,
        ticket_type=TicketType.INSIDER_CASE,
        state=workflow_for(TicketType.INSIDER_CASE).initial_state,
        classification=classification,
        assignment_group_id=body.assignment_group_id,
        requester_id=principal.user_id,
        creator_id=principal.user_id,
    )
    decision = may_open_case(
        principal, new, trigger_kind=trigger.kind, trigger=trigger_resource, by_person=person
    )
    if not decision:
        raise _forbidden(decision)
    async with system_writes(session):
        entities, from_ueba, testing, dlp = (
            await _trigger_facts(session, trigger.reference)
            if ticket_trigger
            else (frozenset(), False, False, False)
        )
        legal_entity = await legal_entity_of(session, insider, body.subject_entity_id)
    refusals = opening_floors(
        insider,
        OpeningFacts(
            trigger_kind=trigger.kind.value,
            trigger_reference=trigger.reference,
            legal_entity_id=legal_entity,
            subject_entity_id=body.subject_entity_id,
            trigger_entity_ids=entities,
            trigger_from_ueba=from_ueba,
            trigger_testing=testing,
        ),
    )
    if refusals:
        raise _floors(refusals)
    if trigger.kind is InsiderTriggerKind.DLP_INCIDENT and not dlp:
        raise ApiError(
            422,
            ErrorCode.VALIDATION_FAILED,
            "A DLP trigger is an incident a DLP source saw",
            {"reason": "trigger_not_dlp", "floor": "IR2", "reasons": ["trigger_not_dlp"]},
        )
    _at_or_above_trigger(classification, floor)
    key = await keys.subject_key(body.subject_entity_id)
    assert legal_entity is not None  # noqa: S101 - IRG8 refused a missing one above
    team_opener = bool(can(principal, Action.TICKET_COMMENT, replace(new, state="open")))
    async with system_writes(session):
        number = await session.scalar(select(ticket_number_seq.next_value()))
        case_id = f"SEC-ITP-{number}"
        await tickets_service_users(session, principal)
        session.add(
            TicketRow(
                id=case_id,
                type=TicketType.INSIDER_CASE,
                title=INSIDER_CASE_TITLE,
                description_md="",
                state=new.state,
                priority=CASE_PRIORITY,
                classification=classification,
                cid_fields=[],
                assignment_group_id=body.assignment_group_id,
                assignee_id=principal.user_id if team_opener else None,
                requester_id=principal.user_id,
                created_by=principal.user_id,
                created_at=now,
            )
        )
        await session.flush()
        row = (
            await session.execute(
                text(
                    "SELECT pseudonym_id, pseudonym_label "
                    "FROM insider_subject_assign(:case_id, :entity_id, :subject_key)"
                ),
                {"case_id": case_id, "entity_id": body.subject_entity_id, "subject_key": key},
            )
        ).one()
        pseudonym = SubjectPseudonym(id=str(row.pseudonym_id), label=str(row.pseudonym_label))
        serializer = Pseudonymiser.build(
            pseudonym, await directory_subject(session, body.subject_entity_id)
        )
        description = serializer.text(body.description_md)
        ticket = await session.scalar(select(TicketRow).where(TicketRow.id == case_id))
        assert ticket is not None  # noqa: S101 - written above
        ticket.description_md = description
        session.add(
            InsiderCaseRecord(
                ticket_id=case_id,
                trigger_kind=trigger.kind.value,
                trigger_reference=_stored(
                    _LINE, serializer.text(trigger.reference), "trigger.reference"
                ),
                trigger_summary=_stored(
                    _JUSTIFICATION, serializer.text(trigger.summary), "trigger.summary"
                ),
                trigger_ticket_id=trigger.reference if ticket_trigger else None,
                legal_entity_id=legal_entity,
                opened_by=principal.user_id,
                opened_at=now,
                review_at=review_at(insider, now),
                config_sha256=insider.sha256(),
            )
        )
        await session.flush()
    await events.emit_on_case(
        session,
        events.CASE_OPENED,
        case_id,
        principal.user_id,
        {
            "triggerKind": trigger.kind.value,
            "triggerTicketId": trigger.reference if ticket_trigger else None,
            "triggerReferenceSha256": None if ticket_trigger else events.sha256(trigger.reference),
            "pseudonymId": pseudonym.id,
            "legalEntityId": legal_entity,
            "classification": classification.value,
            "triggerClassification": None if floor is None else floor.value,
            "assignmentGroupId": body.assignment_group_id,
            "configSha256": insider.sha256(),
        },
        object_text=f"from a trigger of kind {trigger.kind.value.replace('_', ' ')}",
    )
    return await _answer(session, principal, case_id, now, opener=True)


async def tickets_service_users(session: AsyncSession, principal: Principal) -> None:
    """The opener is in the directory cache (as ``tickets.mutations.ensure_caller``)."""
    await ensure_caller(session, principal)


async def start_investigation(
    session: AsyncSession, principal: Principal, case_id: str, now: datetime
) -> InsiderCase:
    """IR2: a whistleblowing case leaves open only with Legal's approval
    (``requestInsiderStartApproval``)."""
    case, _ = await _case(session, principal, case_id, now, for_update=True)
    _works(principal, case, Action.TICKET_TRANSITION, now)
    if case.ticket.state != "open":
        raise _conflict("case_not_open")
    legal_approval_missing = _whistleblowing(case) and not case.start_approved
    if legal_approval_missing:
        raise _conflict("legal_approval_missing", "Legal's approval is missing")
    assignee = case.ticket.assignee_id
    if assignee is None or not await _investigator(session, case, assignee, now):
        assignee = principal.user_id
    async with system_writes(session):
        ticket = await session.scalar(select(TicketRow).where(TicketRow.id == case_id))
        assert ticket is not None  # noqa: S101 - loaded above
        ticket.state = "investigating"
        ticket.assignee_id = assignee
        ticket.updated_at = now
    await events.emit_on_case(
        session,
        events.INVESTIGATION_STARTED,
        case_id,
        principal.user_id,
        {"fromState": "open", "toState": "investigating", "assigneeId": assignee},
    )
    return await _answer(session, principal, case_id, now)


async def _investigator(session: AsyncSession, case: Case, user_id: str, now: datetime) -> bool:
    """``may_investigate``: the assignee works the case (the owning team with the topic)."""
    async with system_writes(session):
        person = await directory_principal(session, user_id)
    return person is not None and bool(can(person, Action.TICKET_TRANSITION, case.resource(now)))


async def refer(
    session: AsyncSession,
    principal: Principal,
    case_id: str,
    body: InsiderReferral,
    now: datetime,
) -> InsiderCase:
    case, _ = await _case(session, principal, case_id, now, for_update=True)
    _works(principal, case, Action.TICKET_TRANSITION, now)
    if case.ticket.state != "investigating":
        raise _conflict("case_not_investigating")
    serializer = await _serializer(session, case)
    reference = _stored(_LINE, serializer.text(body.reference), "reference")
    async with system_writes(session):
        ticket = await session.scalar(select(TicketRow).where(TicketRow.id == case_id))
        record = await session.scalar(
            select(InsiderCaseRecord).where(InsiderCaseRecord.ticket_id == case_id)
        )
        assert ticket is not None  # noqa: S101 - loaded above
        assert record is not None  # noqa: S101 - loaded above
        ticket.state = "referred"
        ticket.updated_at = now
        record.outcome_kind = body.outcome.value
        record.outcome_reference = reference
        record.outcome_recorded_by = principal.user_id
        record.outcome_recorded_at = now
    await events.emit_on_case(
        session,
        events.REFERRED,
        case_id,
        principal.user_id,
        {
            "fromState": "investigating",
            "toState": "referred",
            "outcome": body.outcome.value,
            "referenceSha256": events.sha256(reference),
        },
        object_text="HR" if body.outcome is InsiderOutcomeKind.REFERRED_HR else "Legal",
    )
    return await _answer(session, principal, case_id, now)


async def _expire_approved_reveals(session: AsyncSession, case_id: str) -> list[JsonValue]:
    """A reveal never outlives the case (IR5). Returns the ids of the reveals it ended."""
    ended: list[JsonValue] = []
    for reveal in await session.scalars(
        select(InsiderReveal).where(
            InsiderReveal.case_id == case_id, InsiderReveal.status == "approved"
        )
    ):
        reveal.status = "expired"
        ended.append(str(reveal.id))
    return ended


async def close(
    session: AsyncSession,
    principal: Principal,
    case_id: str,
    body: InsiderClosure,
    now: datetime,
    insider: CompiledInsider,
) -> InsiderCase:
    case, _ = await _case(session, principal, case_id, now, for_update=True)
    _works(principal, case, Action.TICKET_TRANSITION, now)
    state = case.ticket.state
    serializer = await _serializer(session, case)
    payload: dict[str, JsonValue] = {"fromState": state, "toState": "closed"}
    async with system_writes(session):
        ticket = await session.scalar(select(TicketRow).where(TicketRow.id == case_id))
        record = await session.scalar(
            select(InsiderCaseRecord).where(InsiderCaseRecord.ticket_id == case_id)
        )
        assert ticket is not None  # noqa: S101 - loaded above
        assert record is not None  # noqa: S101 - loaded above
        if body.rationale is not None:
            if state != "investigating":
                raise _conflict("case_not_investigating")
            rationale = _stored(_JUSTIFICATION, serializer.text(body.rationale), "rationale")
            record.outcome_kind = InsiderOutcomeKind.NO_FINDING.value
            record.outcome_rationale = rationale
            record.outcome_recorded_by = principal.user_id
            record.outcome_recorded_at = now
            payload["outcome"] = InsiderOutcomeKind.NO_FINDING.value
            payload["rationaleSha256"] = events.sha256(rationale)
        else:
            if state != "referred":
                raise _conflict("case_not_referred")
            assert body.receiving_reference is not None  # noqa: S101 - the contract's shape
            receiving = _stored(
                _LINE, serializer.text(body.receiving_reference), "receivingReference"
            )
            record.receiving_reference = receiving
            record.receiving_recorded_on = body.receiving_recorded_on
            payload["outcome"] = record.outcome_kind
            payload["receivingReferenceSha256"] = events.sha256(receiving)
        ticket.state = "closed"
        ticket.updated_at = now
        payload["revealsEnded"] = await _expire_approved_reveals(session, case_id)
        outcome = InsiderOutcomeKind(record.outcome_kind or "no_finding")
        due = retention_due(insider, outcome, now)
        payload["retentionDueAt"] = None if due is None else due.isoformat()
    await events.emit_on_case(
        session,
        events.CLOSED,
        case_id,
        principal.user_id,
        payload,
        object_text="with no finding" if outcome is InsiderOutcomeKind.NO_FINDING else None,
    )
    return await _answer(session, principal, case_id, now)


async def comment(
    session: AsyncSession,
    principal: Principal,
    case_id: str,
    body: InsiderCommentCreate,
    now: datetime,
) -> InsiderActivityEntry:
    case, level = await _case(session, principal, case_id, now, for_update=True)
    _not_deleted(case)
    _works(principal, case, Action.TICKET_COMMENT, now)
    if case.closed:
        raise _conflict("case_closed", "The case is closed")
    if views.overdue(case, now):
        raise _conflict("review_overdue", "The review date has passed")
    serializer = await _serializer(session, case)
    text_md = serializer.text(body.text_md)
    contains_cid = case.ticket.classification is Classification.CID
    entry_id = uuid4()
    async with system_writes(session):
        row = ActivityEntry(
            id=entry_id,
            ticket_id=case_id,
            kind=ActivityKind.COMMENT,
            actor_id=principal.user_id,
            text_md=text_md,
            classification=case.ticket.classification,
            contains_cid=contains_cid,
            version=1,
            created_at=now,
        )
        session.add(row)
        await session.flush()
        events_payload: dict[str, JsonValue] = {
            "ticketId": case_id,
            "entryId": str(entry_id),
            "version": 1,
            "textSha256": events.sha256(text_md),
            "pseudonymId": case.pseudonym.id,
        }
        emit(
            session,
            event_type=events.COMMENT_CREATED,
            aggregate_type="comment",
            aggregate_id=str(entry_id),
            actor_id=principal.user_id,
            payload=events_payload,
        )
    view = views.View(
        case, None if level is InsiderReadLevel.IDENTITY else serializer, cleared=True
    )
    return views.activity(view, row, [])


async def _notify_next(
    session: AsyncSession,
    case: Case,
    step: InsiderStep,
    approvals: Sequence[ApprovalRecord],
    exclude: set[str],
    actor_id: str,
) -> None:
    requirement = case_requirement(step)
    if requirement is None:
        return
    number = next_step(requirement, approvals)
    if number is None:
        return
    current = requirement.steps[number - 1]
    if current.group is None:
        return
    async with system_writes(session):
        recipients = await events.people(session, current.roles, current.group, exclude)
    await events.notify(session, events.DECISION_NOTIFICATION, recipients, case.ticket.id, actor_id)


async def request_reveal(
    session: AsyncSession,
    principal: Principal,
    case_id: str,
    body: RevealRequestCreate,
    now: datetime,
    insider: CompiledInsider,
) -> RevealRequest:
    case, _ = await _case(session, principal, case_id, now, for_update=True)
    _not_deleted(case)
    resource = case.resource(now)
    decision = may_request(principal, resource, InsiderStep.REVEAL)
    if not decision:
        raise _forbidden(decision)
    refusals = reveal_floors(
        insider, duration_days=body.duration_days, reader_count=len(body.readers)
    )
    if refusals:
        raise _floors(refusals)
    if principal.user_id in body.readers:
        raise _invalid("requester_is_reader", "readers")
    async with system_writes(session):
        for index, reader in enumerate(body.readers):
            person = await directory_principal(session, reader)
            if person is None or not may_name_reader(person, resource):
                raise ApiError(
                    422,
                    ErrorCode.VALIDATION_FAILED,
                    "A reader is not of the owning team, HR or Legal",
                    {"reason": "reader_not_allowed", "field": "readers", "index": index},
                )
    serializer = await _serializer(session, case)
    reason = _stored(_JUSTIFICATION, serializer.text(body.reason), "reason")
    reveal = InsiderReveal(
        id=uuid4(),
        case_id=case_id,
        requested_by=principal.user_id,
        requested_at=now,
        reason=reason,
        readers=list(body.readers),
        duration_days=body.duration_days,
        status="requested",
    )
    async with system_writes(session):
        session.add(reveal)
    await events.emit_on_case(
        session,
        events.REVEAL_REQUESTED,
        case_id,
        principal.user_id,
        {
            "revealId": str(reveal.id),
            "readers": len(body.readers),
            "durationDays": body.duration_days,
            "reasonSha256": events.sha256(reason),
            "pseudonymId": case.pseudonym.id,
        },
        object_text=case.pseudonym.label,
    )
    await _notify_next(
        session,
        case,
        InsiderStep.REVEAL,
        (),
        {principal.user_id, *body.readers, case.record.opened_by},
        principal.user_id,
    )
    view = views.View(case, serializer, cleared=True)
    return views.reveal_request(view, reveal)


async def _approval(
    session: AsyncSession,
    subject_type: ApprovalSubjectType,
    subject_id: UUID,
    step: int,
    requested_by: str,
    principal: Principal,
    decision: ApprovalDecision,
    note: str,
    now: datetime,
) -> None:
    async with system_writes(session):
        session.add(
            ApprovalRow(
                subject_type=subject_type,
                subject_id=str(subject_id),
                step=step,
                requested_by=requested_by,
                approver_id=principal.user_id,
                decision=decision,
                note=note,
                created_at=now,
                decided_at=now,
            )
        )


async def decide_reveal(
    session: AsyncSession,
    principal: Principal,
    case_id: str,
    reveal_id: str,
    body: RevealDecision,
    now: datetime,
) -> RevealRequest:
    case, _ = await _case(session, principal, case_id, now, for_update=True)
    _not_deleted(case)
    reveal = _find(case.reveals, reveal_id)
    if reveal.status != "requested":
        raise _conflict("request_decided", "The request is decided already")
    approvals = case.records(reveal.id)
    decision = may_decide_case_step(
        principal,
        case.resource(now),
        step=InsiderStep.REVEAL,
        requester_id=reveal.requested_by,
        named_reader_ids=frozenset(reveal.readers),
        approvals=approvals,
    )
    if not decision or decision.step is None:
        raise _forbidden(decision)
    requirement = case_requirement(InsiderStep.REVEAL)
    assert requirement is not None  # noqa: S101 - the policy allowed, so the steps exist
    serializer = await _serializer(session, case)
    note = _stored(_LINE, serializer.text(body.note), "note")
    await _approval(
        session,
        ApprovalSubjectType.INSIDER_REVEAL,
        reveal.id,
        decision.step,
        reveal.requested_by,
        principal,
        body.decision,
        note,
        now,
    )
    after_records = (
        *approvals,
        ApprovalRecord(decision.step, principal.user_id, views.approved(body.decision)),
    )
    after = status(requirement, after_records)
    async with system_writes(session):
        row = await session.scalar(select(InsiderReveal).where(InsiderReveal.id == reveal.id))
        assert row is not None  # noqa: S101 - loaded above
        if after is ApprovalStatus.REJECTED:
            row.status = "rejected"
        elif after is ApprovalStatus.APPROVED:
            row.status = "approved"
            row.approved_at = now
            row.expires_at = now + timedelta(days=row.duration_days)
        reveal_status = row.status
    payload: dict[str, JsonValue] = {
        "revealId": str(reveal.id),
        "step": decision.step,
        "decision": body.decision.value,
        "status": reveal_status,
        "pseudonymId": case.pseudonym.id,
    }
    if body.note:
        payload["noteSha256"] = events.sha256(note)
    await events.emit_on_case(
        session,
        events.REVEAL_DECIDED,
        case_id,
        principal.user_id,
        payload,
        object_text=case.pseudonym.label,
    )
    if after is ApprovalStatus.PENDING:
        await _notify_next(
            session,
            case,
            InsiderStep.REVEAL,
            after_records,
            {reveal.requested_by, *reveal.readers, case.record.opened_by, principal.user_id},
            principal.user_id,
        )
    if after is ApprovalStatus.APPROVED:
        await _inform_dpo(session, case_id, principal.user_id)
    refreshed = await records.load(session, case_id, now)
    assert refreshed is not None  # noqa: S101 - loaded above
    view = views.View(refreshed, serializer, cleared=True)
    return views.reveal_request(view, _find(refreshed.reveals, reveal_id))


async def _inform_dpo(session: AsyncSession, case_id: str, actor_id: str) -> None:
    """ADR 0029 Q3: the DPO team is told that a reveal happened (the case, the date, the
    approvers), never of whom: a notification with the case's id only."""
    owner = owner_for(ConfigApiSettings(), ConfigDomainId.INSIDER)
    async with system_writes(session):
        recipients = await events.people(session, (owner.role,), owner.group, ())
    await events.notify(session, events.REVEAL_NOTIFICATION, recipients, case_id, actor_id)


def _find[T: (InsiderReveal, InsiderCollection, ExtensionRow, InsiderStartApproval)](
    rows: Sequence[T], wanted: str
) -> T:
    try:
        key = UUID(wanted)
    except ValueError as error:
        raise not_found() from error
    for row in rows:
        if row.id == key:
            return row
    raise not_found()


async def subject(
    session: AsyncSession, principal: Principal, case_id: str, now: datetime, request: Request
) -> CaseSubject:
    """The identity, for a named reader of an active reveal only (IR5), checked by the
    policy (``identity``) and by the database (``insider_subject_reveal``)."""
    case, level = await _case(session, principal, case_id, now)
    if level is not InsiderReadLevel.IDENTITY:
        raise not_found()
    grant = views.grant(case, principal.user_id, now)
    if grant is None:
        raise not_found()
    row = (
        await session.execute(
            text(
                "SELECT subject_entity_id, pseudonym_id, reveal_id, expires_at "
                "FROM insider_subject_reveal(:case_id)"
            ),
            {"case_id": case_id},
        )
    ).first()
    if row is None:
        raise not_found()
    entity_id = str(row.subject_entity_id)
    async with system_writes(session):
        entity = await session.scalar(select(Entity).where(Entity.id == entity_id))
        user = await session.scalar(select(User).where(User.id == entity_id.split(":", 1)[1]))
    name = (entity.display_name if entity is not None else None) or (
        user.display_name if user is not None else entity_id
    )
    answer = CaseSubject(
        ticket_id=case_id,
        pseudonym=case.pseudonym,
        user_entity_id=entity_id,
        display_name=name[:200],
        legal_entity_id=case.record.legal_entity_id,
        reveal_id=grant.reveal_id,
        reveal_expires_at=grant.expires_at,
    )
    await events.record_reads(
        session,
        principal,
        case_id,
        request,
        now,
        what="subject",
        identity=True,
        pseudonym_id=case.pseudonym.id,
    )
    return answer


async def request_collection(
    session: AsyncSession,
    principal: Principal,
    case_id: str,
    body: CollectionRequestCreate,
    now: datetime,
    insider: CompiledInsider,
) -> CollectionRequest:
    case, _ = await _case(session, principal, case_id, now, for_update=True)
    _not_deleted(case)
    decision = may_request(principal, case.resource(now), InsiderStep.COLLECTION)
    if not decision:
        raise _forbidden(decision)
    if views.overdue(case, now):
        raise _conflict("review_overdue", "The review date has passed")
    refusals = collection_floors(
        insider, window_start=body.window_start, window_end=body.window_end, now=now
    )
    if refusals:
        raise _floors(refusals)
    serializer = await _serializer(session, case)
    reason = _stored(_JUSTIFICATION, serializer.text(body.reason), "reason")
    row = InsiderCollection(
        id=uuid4(),
        case_id=case_id,
        reason=reason,
        requested_by=principal.user_id,
        requested_at=now,
        status="requested",
        sources=list(body.sources),
        window_start=body.window_start,
        window_end=body.window_end,
    )
    async with system_writes(session):
        session.add(row)
    await events.emit_on_case(
        session,
        events.COLLECTION_REQUESTED,
        case_id,
        principal.user_id,
        {
            "collectionId": str(row.id),
            "sources": list(body.sources),
            "windowStart": body.window_start.isoformat(),
            "windowEnd": body.window_end.isoformat(),
            "reasonSha256": events.sha256(reason),
        },
    )
    await _notify_next(
        session,
        case,
        InsiderStep.COLLECTION,
        (),
        {principal.user_id, case.record.opened_by},
        principal.user_id,
    )
    return views.collection(views.View(case, serializer, cleared=True), row)


async def decide_collection(
    session: AsyncSession,
    principal: Principal,
    case_id: str,
    collection_id: str,
    body: CaseDecision,
    now: datetime,
    insider: CompiledInsider,
) -> CollectionRequest:
    case, _ = await _case(session, principal, case_id, now, for_update=True)
    _not_deleted(case)
    found = _find(case.collections, collection_id)
    if found.status != "requested":
        raise _conflict("request_decided", "The request is decided already")
    approvals = case.records(found.id)
    decision = may_decide_case_step(
        principal,
        case.resource(now),
        step=InsiderStep.COLLECTION,
        requester_id=found.requested_by,
        approvals=approvals,
    )
    if not decision or decision.step is None:
        raise _forbidden(decision)
    if body.decision is ApprovalDecision.APPROVE:
        refusals = collection_floors(
            insider, window_start=found.window_start, window_end=found.window_end, now=now
        )
        if refusals:
            raise _floors(refusals)
    requirement = case_requirement(InsiderStep.COLLECTION)
    assert requirement is not None  # noqa: S101 - the policy allowed
    serializer = await _serializer(session, case)
    note = _stored(_LINE, serializer.text(body.note), "note")
    await _approval(
        session,
        ApprovalSubjectType.INSIDER_COLLECTION,
        found.id,
        decision.step,
        found.requested_by,
        principal,
        body.decision,
        note,
        now,
    )
    after = status(
        requirement,
        (
            *approvals,
            ApprovalRecord(decision.step, principal.user_id, views.approved(body.decision)),
        ),
    )
    async with system_writes(session):
        row = await session.scalar(
            select(InsiderCollection).where(InsiderCollection.id == found.id)
        )
        assert row is not None  # noqa: S101 - loaded above
        if after is not ApprovalStatus.PENDING:
            row.status = "approved" if after is ApprovalStatus.APPROVED else "rejected"
            row.decided_by = principal.user_id
            row.decided_at = now
    payload: dict[str, JsonValue] = {
        "collectionId": str(found.id),
        "step": decision.step,
        "decision": body.decision.value,
        "status": row.status,
    }
    if body.note:
        payload["noteSha256"] = events.sha256(note)
    await events.emit_on_case(
        session, events.COLLECTION_DECIDED, case_id, principal.user_id, payload
    )
    return views.collection(views.View(case, serializer, cleared=True), row)


async def request_extension(
    session: AsyncSession,
    principal: Principal,
    case_id: str,
    body: InsiderExtensionCreate,
    now: datetime,
    insider: CompiledInsider,
) -> InsiderExtension:
    case, _ = await _case(session, principal, case_id, now, for_update=True)
    _not_deleted(case)
    decision = may_request(principal, case.resource(now), InsiderStep.EXTENSION)
    if not decision:
        raise _forbidden(decision)
    refusals = extension_floors(
        insider,
        opened_at=case.record.opened_at,
        current_review_at=case.record.review_at,
        days=body.days,
    )
    if refusals:
        raise _floors(refusals)
    serializer = await _serializer(session, case)
    reason = _stored(_JUSTIFICATION, serializer.text(body.reason), "reason")
    row = ExtensionRow(
        id=uuid4(),
        case_id=case_id,
        reason=reason,
        requested_by=principal.user_id,
        requested_at=now,
        status="requested",
        days=body.days,
    )
    async with system_writes(session):
        session.add(row)
    await events.emit_on_case(
        session,
        events.EXTENSION_REQUESTED,
        case_id,
        principal.user_id,
        {"extensionId": str(row.id), "days": body.days, "reasonSha256": events.sha256(reason)},
    )
    await _notify_next(
        session,
        case,
        InsiderStep.EXTENSION,
        (),
        {principal.user_id, case.record.opened_by},
        principal.user_id,
    )
    return views.extension(views.View(case, serializer, cleared=True), row)


async def decide_extension(
    session: AsyncSession,
    principal: Principal,
    case_id: str,
    extension_id: str,
    body: CaseDecision,
    now: datetime,
    insider: CompiledInsider,
) -> InsiderExtension:
    case, _ = await _case(session, principal, case_id, now, for_update=True)
    _not_deleted(case)
    found = _find(case.extensions, extension_id)
    if found.status != "requested":
        raise _conflict("request_decided", "The request is decided already")
    approvals = case.records(found.id)
    decision = may_decide_case_step(
        principal,
        case.resource(now),
        step=InsiderStep.EXTENSION,
        requester_id=found.requested_by,
        approvals=approvals,
    )
    if not decision or decision.step is None:
        raise _forbidden(decision)
    if body.decision is ApprovalDecision.APPROVE:
        refusals = extension_floors(
            insider,
            opened_at=case.record.opened_at,
            current_review_at=case.record.review_at,
            days=found.days,
        )
        if refusals:
            raise _floors(refusals)
    requirement = case_requirement(InsiderStep.EXTENSION)
    assert requirement is not None  # noqa: S101 - the policy allowed
    serializer = await _serializer(session, case)
    note = _stored(_LINE, serializer.text(body.note), "note")
    await _approval(
        session,
        ApprovalSubjectType.INSIDER_EXTENSION,
        found.id,
        decision.step,
        found.requested_by,
        principal,
        body.decision,
        note,
        now,
    )
    after = status(
        requirement,
        (
            *approvals,
            ApprovalRecord(decision.step, principal.user_id, views.approved(body.decision)),
        ),
    )
    new_review: datetime | None = None
    async with system_writes(session):
        row = await session.scalar(select(ExtensionRow).where(ExtensionRow.id == found.id))
        record = await session.scalar(
            select(InsiderCaseRecord).where(InsiderCaseRecord.ticket_id == case_id)
        )
        assert row is not None  # noqa: S101 - loaded above
        assert record is not None  # noqa: S101 - loaded above
        if after is not ApprovalStatus.PENDING:
            row.status = "approved" if after is ApprovalStatus.APPROVED else "rejected"
            row.decided_by = principal.user_id
            row.decided_at = now
        if after is ApprovalStatus.APPROVED:
            new_review = record.review_at + timedelta(days=row.days)
            record.review_at = new_review
            row.review_at = new_review
    payload: dict[str, JsonValue] = {
        "extensionId": str(found.id),
        "step": decision.step,
        "decision": body.decision.value,
        "status": row.status,
        "reviewAt": None if new_review is None else new_review.isoformat(),
    }
    if body.note:
        payload["noteSha256"] = events.sha256(note)
    event = events.EXTENDED if after is ApprovalStatus.APPROVED else events.EXTENSION_REJECTED
    if after is ApprovalStatus.PENDING:
        event = events.EXTENSION_REQUESTED
    await events.emit_on_case(session, event, case_id, principal.user_id, payload)
    return views.extension(views.View(case, serializer, cleared=True), row)


def _whistleblowing(case: Case) -> bool:
    return case.record.trigger_kind == InsiderTriggerKind.WHISTLEBLOWING_REPORT.value


async def request_start_approval(
    session: AsyncSession, principal: Principal, case_id: str, now: datetime
) -> StartApproval:
    """The owning team asks Legal to approve the start of a whistleblowing case (ADR 0029
    IR2's trigger table). No free text: the report stays in the whistleblowing system.
    One open request at a time; after a rejection the team may ask again."""
    case, _ = await _case(session, principal, case_id, now, for_update=True)
    _not_deleted(case)
    decision = may_request(principal, case.resource(now), InsiderStep.START)
    if not decision:
        raise _forbidden(decision)
    if case.ticket.state != "open":
        raise _conflict("case_not_open")
    if not _whistleblowing(case):
        raise _conflict("legal_approval_not_required", "Only a whistleblowing case needs it")
    if case.start_approved:
        raise _conflict("legal_approval_given", "Legal approved the start already")
    if any(a.status == "requested" for a in case.starts):
        raise _conflict("request_pending", "A request waits for Legal already")
    row = InsiderStartApproval(
        id=uuid4(),
        case_id=case_id,
        requested_by=principal.user_id,
        requested_at=now,
        status="requested",
    )
    async with system_writes(session):
        session.add(row)
        await session.flush()
    await events.emit_on_case(
        session,
        events.START_REQUESTED,
        case_id,
        principal.user_id,
        {"startApprovalId": str(row.id), "triggerKind": case.record.trigger_kind},
    )
    await _notify_next(
        session,
        case,
        InsiderStep.START,
        (),
        {principal.user_id, case.record.opened_by},
        principal.user_id,
    )
    return views.start_approval(
        views.View(case, await _serializer(session, case), cleared=True), row
    )


async def decide_start_approval(
    session: AsyncSession,
    principal: Principal,
    case_id: str,
    approval_id: str,
    body: StartApprovalDecision,
    now: datetime,
) -> StartApproval:
    """A ``legal_counsel`` of the step's group approves or rejects the start, with a note;
    never the requester (four-eyes, NFR-05), not even one who is also of the owning team."""
    case, _ = await _case(session, principal, case_id, now, for_update=True)
    _not_deleted(case)
    found = _find(case.starts, approval_id)
    if found.status != "requested":
        raise _conflict("request_decided", "The request is decided already")
    approvals = case.records(found.id)
    decision = may_decide_case_step(
        principal,
        case.resource(now),
        step=InsiderStep.START,
        requester_id=found.requested_by,
        approvals=approvals,
    )
    if not decision or decision.step is None:
        raise _forbidden(decision)
    if case.ticket.state != "open":
        raise _conflict("case_not_open")
    requirement = case_requirement(InsiderStep.START)
    assert requirement is not None  # noqa: S101 - the policy allowed
    serializer = await _serializer(session, case)
    note = _stored(_LINE, serializer.text(body.note), "note")
    if not note.strip():
        raise _invalid("note_required", "note")
    await _approval(
        session,
        ApprovalSubjectType.INSIDER_START,
        found.id,
        decision.step,
        found.requested_by,
        principal,
        body.decision,
        note,
        now,
    )
    after = status(
        requirement,
        (
            *approvals,
            ApprovalRecord(decision.step, principal.user_id, views.approved(body.decision)),
        ),
    )
    async with system_writes(session):
        row = await session.scalar(
            select(InsiderStartApproval).where(InsiderStartApproval.id == found.id)
        )
        assert row is not None  # noqa: S101 - loaded above
        if after is not ApprovalStatus.PENDING:
            row.status = "approved" if after is ApprovalStatus.APPROVED else "rejected"
            row.decided_by = principal.user_id
            row.decided_at = now
        decided_status = row.status
    await events.emit_on_case(
        session,
        events.START_DECIDED,
        case_id,
        principal.user_id,
        {
            "startApprovalId": str(found.id),
            "step": decision.step,
            "decision": body.decision.value,
            "status": decided_status,
            "noteSha256": events.sha256(note),
        },
    )
    if after is ApprovalStatus.PENDING:
        await _notify_next(
            session,
            case,
            InsiderStep.START,
            (*approvals, ApprovalRecord(decision.step, principal.user_id, True)),
            {found.requested_by, case.record.opened_by, principal.user_id},
            principal.user_id,
        )
    refreshed = await records.load(session, case_id, now)
    assert refreshed is not None  # noqa: S101 - loaded above
    view = views.View(refreshed, serializer, cleared=True)
    return views.start_approval(view, _find(refreshed.starts, approval_id))


async def get_stub(
    session: AsyncSession, principal: Principal, case_id: str, now: datetime
) -> TicketStub:
    case, _ = await _case(session, principal, case_id, now, levels=STUB_LEVELS)
    return views.stub(case)


async def get_case(
    session: AsyncSession, principal: Principal, case_id: str, now: datetime, request: Request
) -> InsiderCase:
    case, level = await _case(session, principal, case_id, now)
    _not_deleted(case)
    answer = await _answer(session, principal, case_id, now)
    await events.record_reads(
        session,
        principal,
        case_id,
        request,
        now,
        what="case",
        identity=level is InsiderReadLevel.IDENTITY,
        pseudonym_id=case.pseudonym.id,
    )
    return answer


def _cursor(row: ActivityEntry) -> str:
    raw = f"{row.created_at.isoformat()}|{row.id}".encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _position(cursor: str) -> tuple[datetime, UUID]:
    try:
        padded = cursor + "=" * (-len(cursor) % 4)
        moment, entry = base64.urlsafe_b64decode(padded).decode().split("|")
        parsed = datetime.fromisoformat(moment)
        if parsed.tzinfo is None:
            raise ValueError("cursor")
        return parsed, UUID(entry)
    except (ValueError, binascii.Error, UnicodeDecodeError) as error:
        raise _invalid("invalid_cursor", "cursor") from error


async def activity(
    session: AsyncSession,
    principal: Principal,
    case_id: str,
    query: InsiderActivityQuery,
    now: datetime,
    request: Request,
) -> Page[InsiderActivityEntry]:
    case, level = await _case(session, principal, case_id, now)
    _not_deleted(case)
    view = await _view(session, principal, case, level)
    stmt = select(ActivityEntry).where(ActivityEntry.ticket_id == case_id)
    if query.cursor is not None:
        moment, entry = _position(query.cursor)
        stmt = stmt.where(
            (ActivityEntry.created_at > moment)
            | ((ActivityEntry.created_at == moment) & (ActivityEntry.id > entry))
        )
    async with system_writes(session):
        rows = list(
            await session.scalars(
                stmt.order_by(ActivityEntry.created_at, ActivityEntry.id).limit(query.limit + 1)
            )
        )
        page_rows = rows[: query.limit]
        files: dict[UUID, list[CommentAttachment]] = {}
        ids = [r.id for r in page_rows]
        if ids:
            for file in await session.scalars(
                select(CommentAttachment)
                .where(CommentAttachment.entry_id.in_(ids))
                .order_by(CommentAttachment.created_at, CommentAttachment.id)
            ):
                files.setdefault(file.entry_id, []).append(file)
    items = [views.activity(view, r, files.get(r.id, [])) for r in page_rows]
    more = len(rows) > query.limit
    await events.record_reads(
        session,
        principal,
        case_id,
        request,
        now,
        what="activity",
        identity=level is InsiderReadLevel.IDENTITY,
        pseudonym_id=case.pseudonym.id,
    )
    return Page[InsiderActivityEntry](
        items=items, next_cursor=_cursor(page_rows[-1]) if more and page_rows else None
    )


async def evidence(
    session: AsyncSession, principal: Principal, case_id: str, now: datetime, request: Request
) -> InsiderCaseEvidence:
    """The evidence: only for whoever reads the case's signals (the owning team, never
    ``auditor`` or a case role: IR3 "never the evidence payloads")."""
    case, level = await _case(session, principal, case_id, now)
    _not_deleted(case)
    resource = case.resource(now)
    signal_resource = replace(resource, kind=ResourceKind.SIGNAL, id="", ticket_id=case_id)
    if not can(principal, Action.SIGNAL_READ, signal_resource):
        raise not_found()
    view = await _view(session, principal, case, level)
    async with system_writes(session):
        files = list(
            await session.scalars(
                select(CommentAttachment)
                .where(CommentAttachment.ticket_id == case_id)
                .order_by(CommentAttachment.created_at, CommentAttachment.id)
                .limit(200)
            )
        )
        signals = list(
            await session.scalars(
                select(Signal)
                .where(Signal.ticket_id == case_id)
                .order_by(Signal.observed_at, Signal.id)
                .limit(200)
            )
        )
        sections = list(
            await session.scalars(
                select(ContextSection)
                .where(ContextSection.ticket_id == case_id)
                .order_by(ContextSection.kind)
            )
        )
        bronze = await session.scalar(
            select(func.count())
            .select_from(BronzeEvidence)
            .where(BronzeEvidence.ticket_id == case_id)
        )
    answer = InsiderCaseEvidence(
        ticket_id=case_id,
        attachments=[views.attachment(view, f) for f in files],
        signals=[views.signal(view, s) for s in signals],
        context_sections=[views.section(view, s) for s in sections],
        bronze_rows=int(bronze or 0),
    )
    await events.record_reads(
        session,
        principal,
        case_id,
        request,
        now,
        what="evidence",
        identity=level is InsiderReadLevel.IDENTITY,
        pseudonym_id=case.pseudonym.id,
    )
    return answer


async def download_file(
    session: AsyncSession,
    principal: Principal,
    case_id: str,
    attachment_id: str,
    now: datetime,
    request: Request,
) -> Response:
    """A case file, for a holder of a running reveal of the owning team only (IR3, IR5).

    Every miss answers 404, the answer of a file that does not exist: a reader below the
    ``identity`` level (no running reveal, or not cleared for the case's classification:
    AN-054 ends such a reveal), a reveal holder who does not read the case's evidence (HR,
    Legal: IR3 "never the evidence payloads"), a reveal the database does not confirm
    (``insider_subject_reveal``), a file of another work item. A legal hold does not
    block reading. A document not scanned clean answers 409 ``attachment_not_available``;
    a stored hash that does not match the bytes 409 ``file_hash_mismatch``, recorded and
    noted first. Each download is one ``insider.file_read`` and one activity entry,
    committed before the bytes leave (``files``)."""
    files.same_site(request)
    case, level = await _case(session, principal, case_id, now)
    _not_deleted(case)
    if level is not InsiderReadLevel.IDENTITY:
        raise not_found()
    signal_resource = replace(
        case.resource(now), kind=ResourceKind.SIGNAL, id="", ticket_id=case_id
    )
    if not can(principal, Action.SIGNAL_READ, signal_resource):
        raise not_found()
    grant = views.grant(case, principal.user_id, now)
    if grant is None:
        raise not_found()
    confirmed = (
        await session.execute(
            text("SELECT reveal_id FROM insider_subject_reveal(:case_id)"),
            {"case_id": case_id},
        )
    ).first()
    if confirmed is None:
        raise not_found()
    reveal_id = str(confirmed.reveal_id)
    try:
        file_id = UUID(attachment_id)
    except ValueError:
        raise not_found() from None
    async with system_writes(session):
        row = await session.scalar(
            select(CommentAttachment).where(
                CommentAttachment.id == file_id, CommentAttachment.ticket_id == case_id
            )
        )
    if row is None:
        raise not_found()
    if row.kind is AttachmentKind.DOCUMENT and row.scan_status is not AttachmentScanStatus.CLEAN:
        raise ApiError(
            409,
            ErrorCode.CONFLICT,
            "This file cannot be downloaded: it has not been scanned clean",
            {
                "reason": AttachmentRefusal.NOT_AVAILABLE.value,
                "scanStatus": row.scan_status.value,
            },
        )
    async with system_writes(session):
        content = await session.scalar(
            select(CommentAttachment.content).where(CommentAttachment.id == row.id)
        )
    if content is None:
        raise not_found()
    label = views.label(await _serializer(session, case), row.file_name)
    if not files.matches(content, row.sha256):
        await files.record_mismatch(
            session,
            principal,
            case,
            row,
            label=label,
            reveal_id=reveal_id,
            computed_sha256=hashlib.sha256(content).hexdigest(),
            request=request,
            now=now,
        )
        raise files.mismatch()
    await files.record_download(
        session,
        principal,
        case,
        row,
        label=label,
        reveal_id=reveal_id,
        request=request,
        now=now,
    )
    return Response(content=content, headers=files.headers(row.media_type.value, label))
