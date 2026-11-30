"""The mutations of a breach (ADR 0028 PD1 to PD3): open, correct awareness, assess, sign
off, draft, notify. Each checks the policy, validates, writes and emits exactly one event
(``breaches.events``); a request that changes nothing emits nothing.

Order inside a mutation: lock the ticket (``FOR UPDATE``), 404 when hidden, 403 for the
action, 409 or 422 for the change, write, emit. Every decision goes through
``vibesoar_policy.breaches.may_decide_breach`` (the ``group`` steps of the controller's DPO
team, never the author, the requester or the creator, ``breach_steps_mismatch`` when the
``rbac`` steps and the ``privacy`` controllers disagree).
"""

from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Final

from pydantic import JsonValue
from sqlalchemy import ColumnElement, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.authz import authorize
from vibesoar_api.authz.serializers import may_reveal_cid
from vibesoar_api.breaches import delay_reasons, events, records, rights, text, times
from vibesoar_api.breaches.records import Breach, conflict
from vibesoar_api.compliance.graph import ticket_facts
from vibesoar_api.compliance.privacy import is_privacy_regime
from vibesoar_api.compliance.service import regime_for_reporting
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.tickets.mutations import ensure_caller
from vibesoar_api.tickets.service import (
    LoadedTicket,
    load,
    not_found,
    readable,
    require_readable,
)
from vibesoar_compliance import Catalog, TicketFacts
from vibesoar_compliance.documents import Signal
from vibesoar_compliance.privacy import method
from vibesoar_compliance.privacy.compiled import CompiledPrivacy
from vibesoar_compliance.privacy.vocabulary import rating_rank
from vibesoar_compliance.signals import detect
from vibesoar_contracts.breaches import (
    EU_MEMBER_STATES,
    BreachApprovalStatus,
    BreachAssessment,
    BreachAssessmentContent,
    BreachAssessmentMaskedField,
    BreachAssessmentUpdate,
    BreachCreate,
    BreachDecision,
    BreachDiscoveredCorrection,
    BreachDiscovery,
    BreachDiscoveryCorrection,
    BreachDiscoveryMaskedField,
    BreachDiscoveryRequest,
    BreachDraft,
    BreachDraftCreate,
    BreachDraftMaskedField,
    BreachLateSubmission,
    BreachNotice,
    BreachNoticeCreate,
    BreachNoticeMaskedField,
    BreachNoticeSectionText,
    BreachNoticeSent,
    BreachSignOff,
    BreachSignOffRequest,
    DocumentationPart,
    Jurisdiction,
    NoticeChannel,
    breach_subject_id,
)
from vibesoar_contracts.enums import (
    ApprovalDecision,
    ApprovalSubjectType,
    Classification,
    EntityKind,
    ErrorCode,
    Priority,
    TicketType,
)
from vibesoar_contracts.ids import TICKET_PREFIX
from vibesoar_contracts.workflows import workflow_for
from vibesoar_db.models import Approval as ApprovalRow
from vibesoar_db.models import AssignmentGroup as GroupRow
from vibesoar_db.models import BreachAssessmentRevision as RevisionRow
from vibesoar_db.models import BreachDiscoveryRequestRow as DiscoveryRequestRow
from vibesoar_db.models import BreachDraftRow, BreachNoticeRow, BreachRow, ticket_number_seq
from vibesoar_db.models import Ticket as TicketRow
from vibesoar_db.models import TicketDiscoveredCorrection as CorrectionRow
from vibesoar_policy import CID_MASK, Action, Reason, Resource, ResourceKind, active_policy
from vibesoar_policy.breaches import (
    breach_requirement,
    may_decide_breach,
    may_decide_breach_correction,
    may_open_breach,
    steps_match,
)
from vibesoar_policy.classification import rank, type_clearance
from vibesoar_policy.four_eyes import next_step
from vibesoar_policy.model import ApprovalRecord, Decision
from vibesoar_policy.policy_set import BreachStep

DEFAULT_PRIORITY: Final = Priority.HIGH
"""A breach without a priority (ADR 0028 names none for the controller): high, the
stricter choice, since a 72-hour clock may run."""
CLOCK_SKEW: Final = timedelta(minutes=5)
"""A sending may be recorded at most this far in the future (clock differences)."""
EDITABLE_STATES: Final = frozenset({"new", "assessing", "signed_off"})
"""Where the assessment may change. In ``signed_off`` the edit lapses the sign-off and the
breach returns to ``assessing`` (PD1). From ``notifying`` on it is fixed: the workflow has
no way back to a sign-off, so what was signed is what is notified."""
OPEN_STATES: Final = frozenset({"new", "assessing", "signed_off", "notifying"})
MIN_REASON: Final = 20
"""The shortest reason of a correction of awareness (0048's and 0064's checks)."""
FREE_TEXT: Final = ("consequences_md", "measures_md", "rationale_md")
CONFLICT_REASONS: Final = frozenset(
    {
        Reason.NOT_WAITING,
        Reason.ALREADY_DECIDED,
        Reason.NOT_APPROVABLE,
        Reason.BREACH_STEPS_MISMATCH,
    }
)

STEP_SUBJECT: Final = {
    BreachStep.ASSESSMENT: ApprovalSubjectType.BREACH_ASSESSMENT,
    BreachStep.DRAFT: ApprovalSubjectType.BREACH_DRAFT,
    BreachStep.NOTICE: ApprovalSubjectType.BREACH_NOTICE,
}


class Outcome(StrEnum):
    APPROVED = "approved"
    """Every step approved."""
    STEP = "step"
    """One step approved, another one follows."""
    REJECTED = "rejected"


def _closed_or_open(breach: Breach) -> None:
    if breach.state not in OPEN_STATES:
        raise conflict("breach_closed", "A closed breach stays as it is in the register")


def _masked(principal: Principal, breach: Breach) -> bool:
    """Free text of a ``cid`` breach needs need-to-know (NFR-07)."""
    return breach.ticket.model.classification is Classification.CID and not may_reveal_cid(
        principal, breach.ticket.resource
    )


def cid_revealed(principal: Principal, breach: Breach) -> bool:
    """Whether a read of this breach shows its CID unmasked (AN-046): a ``cid`` breach and
    ``cid.reveal`` (``revealByTicketType``, the controller's DPO team with ``cid``
    clearance). The sensitive-read record of the read says so (NFR-06)."""
    return breach.ticket.model.classification is Classification.CID and not _masked(
        principal, breach
    )


def _breach_clearance(principal: Principal) -> Classification:
    """The caller's clearance on a breach (``type_clearance``): never the raw IdP value, so
    a bound approver's ``cid`` counts only where its role reveals breaches (AN-046)."""
    return type_clearance(principal, TicketType.DATA_BREACH)


def controller_team(privacy: CompiledPrivacy, controller_id: str) -> str:
    found = method.controller(privacy, controller_id)
    if found is None or found.dpo_team is None:
        raise conflict(
            "breach_steps_mismatch",
            "The privacy configuration names no DPO team for this breach's controller",
        )
    return found.dpo_team


def _never_below_parent(requested: Classification, parent: LoadedTicket | None) -> Classification:
    """A breach is never less protected than its parent."""
    if parent is not None and rank(parent.model.classification) > rank(requested):
        return parent.model.classification
    return requested


def _ordered_within_one_transaction() -> ColumnElement[datetime]:
    """``clock_timestamp()``: the rows of one transaction keep the order they were written in."""
    return func.clock_timestamp()


def _awareness_floor(parent: LoadedTicket | None) -> datetime | None:
    """The earliest awareness a breach of ``parent`` may have: the parent's own
    ``discoveredAt``, else its creation (the stricter reading: the breach cannot be known
    before the ticket that revealed it)."""
    if parent is None:
        return None
    return parent.row.discovered_at or parent.model.created_at


def _check_awareness(
    discovered_at: datetime, field: str, *, latest: datetime, parent: LoadedTicket | None
) -> None:
    if discovered_at > latest:
        raise text.invalid(
            field, "discovered_after_creation", "Awareness is never later than the breach ticket"
        )
    floor = _awareness_floor(parent)
    if floor is not None and discovered_at < floor:
        raise text.invalid(
            field,
            "discovered_before_parent",
            "Awareness is never earlier than the ticket that revealed the breach",
        )


async def create_breach(
    session: AsyncSession,
    principal: Principal,
    body: BreachCreate,
    now: datetime,
    privacy: CompiledPrivacy,
) -> str:
    """Open a breach of one controller, routed to its DPO team. Returns the new id."""
    controller = method.as_contract(privacy, body.controller_id)
    if controller is None:
        raise text.invalid("controllerId", "unknown_controller", "Unknown controller")
    parent: LoadedTicket | None = None
    if body.parent_id is not None:
        parent = await require_readable(session, principal, body.parent_id, now)
    classification = _never_below_parent(body.classification, parent)
    resource = Resource(
        kind=ResourceKind.TICKET,
        ticket_type=TicketType.DATA_BREACH,
        state=workflow_for(TicketType.DATA_BREACH).initial_state,
        classification=classification,
        assignment_group_id=controller.dpo_team_id,
        requester_id=principal.user_id,
        creator_id=principal.user_id,
    )
    decision = may_open_breach(
        principal,
        resource,
        parent=None if parent is None else parent.resource,
        dpo_team_ids=method.dpo_team_ids(privacy),
    )
    if not decision:
        if not rights.has_breach_rights(principal):
            raise not_found()
        raise ApiError(403, ErrorCode.FORBIDDEN, "Not permitted", {"reason": decision.reason.value})
    if rank(classification) > rank(_breach_clearance(principal)):
        raise ApiError(
            403,
            ErrorCode.FORBIDDEN,
            "The breach would be classified above your clearance",
            {"reason": "classification_above_clearance"},
        )
    _check_awareness(body.discovered_at, "discoveredAt", latest=now, parent=parent)
    if (
        await session.scalar(select(GroupRow.id).where(GroupRow.id == controller.dpo_team_id))
        is None
    ):
        raise text.invalid("controllerId", "dpo_team_unknown", "The DPO team does not exist")
    rationale = text.normalise(body.discovered_rationale, "discoveredRationale")
    text.refuse_cid_patterns(rationale, "discoveredRationale")
    title = text.normalise(body.title, "title")
    text.refuse_cid_patterns(title, "title")
    priority = body.priority or DEFAULT_PRIORITY
    await ensure_caller(session, principal)
    number = await session.scalar(select(ticket_number_seq.next_value()))
    ticket_id = f"{TICKET_PREFIX[TicketType.DATA_BREACH]}-{number}"
    session.add(
        TicketRow(
            id=ticket_id,
            type=TicketType.DATA_BREACH,
            title=title,
            state=resource.state,
            priority=priority,
            classification=classification,
            cid_fields=[],
            assignment_group_id=controller.dpo_team_id,
            requester_id=principal.user_id,
            created_by=principal.user_id,
            parent_id=None if parent is None else parent.model.id,
            discovered_at=body.discovered_at,
            created_at=now,
        )
    )
    await session.flush()
    session.add(
        BreachRow(
            ticket_id=ticket_id,
            controller_id=controller.id,
            discovered_rationale=rationale,
        )
    )
    await session.flush()
    events.emit(
        session,
        events.CREATED,
        ticket_id,
        principal.user_id,
        {
            "verb": "opened",
            "object": f"a possible personal-data breach of {controller.name}"[:500],
            "type": TicketType.DATA_BREACH.value,
            "state": resource.state,
            "controllerId": controller.id,
            "assignmentGroupId": controller.dpo_team_id,
            "parentId": None if parent is None else parent.model.id,
            "priority": priority.value,
            "classification": classification.value,
            "discoveredAt": body.discovered_at.isoformat(),
            "discoveredRationaleSha256": events.sha256(rationale),
        },
    )
    await session.flush()
    return ticket_id


async def _parent(
    session: AsyncSession, principal: Principal, breach: Breach, now: datetime
) -> LoadedTicket | None:
    """The parent ticket when the caller reads it, else ``None``."""
    parent_id = breach.ticket.model.parent_id
    if parent_id is None:
        return None
    found = await load(session, parent_id, now)
    if found is None:
        return None
    return found if readable(principal, found) else None


def _at(value: datetime) -> str:
    """A time in the activity sentence: UTC to the minute (a time is never personal data)."""
    return value.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC")


def _from_to(previous: datetime, corrected: datetime) -> str:
    return f"from {_at(previous)} to {_at(corrected)}"


async def request_discovery_correction(
    session: AsyncSession,
    principal: Principal,
    breach: Breach,
    body: BreachDiscoveredCorrection,
    now: datetime,
    privacy: CompiledPrivacy,
) -> None:
    """Ask for a correction of awareness, with its reason (PD1, AN-060). Only to an
    **earlier** time: the reporting clocks run from ``discoveredAt``
    (``vibesoar_api.compliance``), so a later awareness would extend a running clock, which
    PD1 forbids ("a running clock takes the earlier due time"). Nothing moves until another
    member of the controller's DPO team approves it (:func:`decide_discovery_correction`,
    four-eyes, NFR-05); one request waits at a time. A breach always has an awareness time
    (``ck_tickets_breach_discovered``)."""
    authorize(principal, Action.BREACH_ASSESS, breach.ticket.resource)
    _closed_or_open(breach)
    previous = breach.ticket.row.discovered_at
    if previous is None:
        raise conflict("hash_mismatch", "The breach has no awareness time")
    if body.discovered_at == previous:
        return
    if body.discovered_at > previous:
        raise conflict(
            "discovered_only_earlier",
            "A correction moves awareness earlier only: a running clock never extends",
        )
    parent = None
    if breach.ticket.model.parent_id is not None:
        parent = await load(session, breach.ticket.model.parent_id, now)
    _check_awareness(
        body.discovered_at, "discoveredAt", latest=breach.ticket.model.created_at, parent=parent
    )
    reason = text.normalise(body.reason, "reason")
    text.refuse_cid_patterns(reason, "reason")
    if len(reason) < MIN_REASON:
        raise text.invalid("reason", "too_short", "Give the reason in at least 20 characters")
    sha256 = records.discovery_sha256(breach.id, previous, body.discovered_at, reason)
    pending = await records.pending_discovery(session, breach)
    if pending is not None:
        same_request_again = pending.row.sha256 == sha256
        if same_request_again:
            return
        raise conflict(
            "correction_pending",
            "A correction of awareness waits for its decision: decide it first",
        )
    team = _require_steps(privacy, breach)
    await ensure_caller(session, principal)
    row = DiscoveryRequestRow(
        ticket_id=breach.id,
        previous_at=previous,
        discovered_at=body.discovered_at,
        reason=reason,
        sha256=sha256,
        requested_by=principal.user_id,
    )
    session.add(row)
    await session.flush()
    session.add(
        ApprovalRow(
            subject_type=ApprovalSubjectType.BREACH_DISCOVERY,
            subject_id=str(row.id),
            step=1,
            requested_by=principal.user_id,
            approver_group_id=team,
        )
    )
    await session.flush()
    events.emit(
        session,
        events.DISCOVERY_CORRECTION_REQUESTED,
        breach.id,
        principal.user_id,
        {
            "verb": "asked",
            "object": "to correct when the controller became aware of the breach, "
            + _from_to(previous, body.discovered_at),
            "requestId": str(row.id),
            "previousAt": previous.isoformat(),
            "discoveredAt": body.discovered_at.isoformat(),
            "reasonSha256": events.sha256(reason),
            "sha256": sha256,
            "approverGroupId": team,
        },
    )


async def decide_discovery_correction(
    session: AsyncSession,
    principal: Principal,
    breach: Breach,
    body: BreachDecision,
    now: datetime,
    privacy: CompiledPrivacy,
) -> None:
    """Approve or reject the pending correction (AN-060): an approver of the controller's
    DPO team through the sign-off's steps (``may_decide_breach_correction``), never the
    requester (and the ``four_eyes`` check of ``approvals``), bound to the request's hash.
    Every rule of the request is checked again before anything is written; the last
    approval writes the correction (0048's row) and moves ``discoveredAt`` in this
    transaction, so every clock that counts from awareness moves with it."""
    _deciders_only(principal)
    requests = await records.discovery_requests(session, breach)
    latest = requests[0] if requests else None
    if latest is None:
        raise conflict(Reason.NOT_WAITING.value, "No correction of awareness was asked")
    if latest.status is BreachApprovalStatus.LAPSED:
        raise conflict(
            "correction_lapsed",
            "The awareness or the breach changed since the correction was asked",
        )
    if latest.status is not BreachApprovalStatus.PENDING:
        raise conflict(Reason.ALREADY_DECIDED.value, "The correction is decided")
    row = latest.row
    if body.sha256 != row.sha256:
        raise conflict("hash_mismatch", "You reviewed another correction")
    team = controller_team(privacy, breach.record.controller_id)
    verdict = may_decide_breach_correction(
        principal,
        breach.ticket.resource,
        controller_id=breach.record.controller_id,
        dpo_team_id=team,
        requester_id=row.requested_by,
        approvals=latest.decisions.records,
    )
    previous = breach.ticket.row.discovered_at
    if verdict and body.decision is ApprovalDecision.APPROVE:
        if previous is None or row.discovered_at >= previous:
            raise conflict(
                "discovered_only_earlier",
                "A correction moves awareness earlier only: a running clock never extends",
            )
        parent = None
        if breach.ticket.model.parent_id is not None:
            parent = await load(session, breach.ticket.model.parent_id, now)
        _check_awareness(
            row.discovered_at, "discoveredAt", latest=breach.ticket.model.created_at, parent=parent
        )
    outcome = await _fill(
        session,
        principal,
        breach,
        BreachStep.ASSESSMENT,
        ApprovalSubjectType.BREACH_DISCOVERY,
        str(row.id),
        latest.decisions,
        verdict,
        body,
        now,
    )
    span = _from_to(row.previous_at, row.discovered_at)
    payload = _decision_payload(
        body,
        outcome,
        requestId=str(row.id),
        requestedBy=row.requested_by,
        previousAt=row.previous_at.isoformat(),
        discoveredAt=row.discovered_at.isoformat(),
        reasonSha256=events.sha256(row.reason),
    )
    if outcome is Outcome.APPROVED:
        session.add(
            CorrectionRow(
                ticket_id=breach.id,
                previous_at=row.previous_at,
                corrected_at=row.discovered_at,
                reason=row.reason,
                corrected_by=row.requested_by,
            )
        )
        await session.flush()
        breach.ticket.row.discovered_at = row.discovered_at
        breach.ticket.row.updated_at = now
        await session.flush()
        event = events.DISCOVERED_CORRECTED
        payload |= {
            "verb": "corrected",
            "object": f"when the controller became aware of the breach, {span}",
        }
    elif outcome is Outcome.REJECTED:
        event = events.DISCOVERY_CORRECTION_REJECTED
        payload |= {
            "verb": "rejected",
            "object": f"the correction of when the controller became aware, {span}",
        }
    else:
        event = events.DISCOVERY_CORRECTION_STEP_APPROVED
        payload |= {
            "verb": "approved a step of",
            "object": f"the correction of when the controller became aware, {span}",
        }
    events.emit(session, event, breach.id, principal.user_id, payload)


async def discovery_view(
    session: AsyncSession, principal: Principal, breach: Breach, catalog: Catalog
) -> BreachDiscovery:
    """``getBreachDiscovery``: the awareness, its rationale, the corrections applied, the
    requests and the submissions late after they were sent (AN-081,
    ``delay_reasons.late_view``); free text masked on a ``cid`` breach without
    need-to-know (NFR-07)."""
    masked = _masked(principal, breach)
    requests = await records.discovery_requests(session, breach)
    approvers: dict[tuple[datetime, datetime], str] = {}
    for found in requests:
        last = found.decisions.last_decided
        if found.status is BreachApprovalStatus.APPROVED and last is not None:
            key = (found.row.previous_at, found.row.discovered_at)
            approvers.setdefault(key, last.approver_id or "")
    corrections = [
        BreachDiscoveryCorrection(
            previous_at=c.previous_at,
            corrected_at=c.corrected_at,
            reason=CID_MASK if masked else c.reason,
            requested_by=c.corrected_by,
            approved_by=approvers.get((c.previous_at, c.corrected_at)) or None,
            applied_at=c.created_at,
        )
        for c in await records.discovery_corrections(session, breach.id)
    ]
    items: list[BreachDiscoveryRequest] = []
    for found in requests:
        decided = found.status in {BreachApprovalStatus.APPROVED, BreachApprovalStatus.REJECTED}
        last = found.decisions.last_decided if decided else None
        items.append(
            BreachDiscoveryRequest(
                id=str(found.row.id),
                previous_at=found.row.previous_at,
                discovered_at=found.row.discovered_at,
                reason=CID_MASK if masked else found.row.reason,
                sha256=found.row.sha256,
                status=found.status,
                requested_by=found.row.requested_by,
                requested_at=found.row.created_at,
                decided_by=None if last is None else last.approver_id,
                decided_at=None if last is None else last.decided_at,
                note="" if last is None else (CID_MASK if masked and last.note else last.note),
            )
        )
    discovered = breach.ticket.row.discovered_at or breach.ticket.model.created_at
    rationale = breach.record.discovered_rationale
    late = await delay_reasons.late_view(session, breach, catalog, masked=masked)
    shown = BreachDiscovery(
        ticket_id=breach.id,
        discovered_at=discovered,
        discovered_rationale=CID_MASK if masked else rationale,
        corrections=corrections,
        requests=items,
        late_submissions=late,
        masked_fields=_discovery_masked(corrections, items, late) if masked else [],
    )
    if times.dates_masked(principal, breach):
        return times.discovery(principal, shown)
    return shown


def _discovery_masked(
    corrections: list[BreachDiscoveryCorrection],
    requests: list[BreachDiscoveryRequest],
    late: list[BreachLateSubmission],
) -> list[BreachDiscoveryMaskedField]:
    """What a masked :func:`discovery_view` replaced (AN-079): the rationale, the reasons
    where there are corrections and requests, the notes where a decided request has one,
    the reasons for a delay where one was given after the sending (AN-081)."""
    names = [BreachDiscoveryMaskedField.DISCOVERED_RATIONALE]
    if corrections:
        names.append(BreachDiscoveryMaskedField.CORRECTIONS_REASON)
    if requests:
        names.append(BreachDiscoveryMaskedField.REQUESTS_REASON)
    if any(r.note for r in requests):
        names.append(BreachDiscoveryMaskedField.REQUESTS_NOTE)
    if any(s.reasons for s in late):
        names.append(BreachDiscoveryMaskedField.LATE_SUBMISSIONS_REASONS_REASON)
    return names


def missing_parts(content: BreachAssessmentContent | None) -> list[DocumentationPart]:
    """What complete documentation lacks (PD4; GDPR Art. 33(5), DSV Art. 15(4)): the facts,
    the effects, the remedial action."""
    p = DocumentationPart
    if content is None:
        return list(p)
    missing: list[DocumentationPart] = []
    checks = (
        (p.BREACH_TYPES, bool(content.breach_types)),
        (p.DATA_CATEGORIES, bool(content.data_categories)),
        (p.SUBJECT_CATEGORIES, bool(content.subject_categories)),
        (p.SUBJECTS_APPROX, content.subjects_approx is not None),
        (p.RECORDS_APPROX, content.records_approx is not None),
        (p.CONSEQUENCES, bool(content.consequences_md.strip())),
        (p.RISK_RATING, content.risk_rating is not None),
        (p.RATIONALE, bool(content.rationale_md.strip())),
        (p.MEASURES, bool(content.measures_md.strip())),
    )
    for part, present in checks:
        if not present:
            missing.append(part)
    return missing


def missing_for_sign_off(content: BreachAssessmentContent) -> list[str]:
    """Beyond the documentation, the PD2 fields a sign-off covers: the risk evaluation and
    the decision on informing the data subjects."""
    fields = (
        ("likelihood", content.likelihood),
        ("severity", content.severity),
        ("subjectInformationNeeded", content.subject_information_needed),
    )
    return [name for name, value in fields if value is None]


def _clean_content(
    principal: Principal,
    breach: Breach,
    content: BreachAssessmentContent,
    previous: BreachAssessmentContent | None,
) -> BreachAssessmentContent:
    """Normalise the free text (and the CID check). A caller who reads the breach masked
    and sends the mask back keeps the stored text of that field."""
    masked = _masked(principal, breach)
    update: dict[str, object] = {}
    for name in FREE_TEXT:
        value: str = getattr(content, name)
        field = "content." + "".join(
            part if i == 0 else part.capitalize() for i, part in enumerate(name.split("_"))
        )
        if masked and value == CID_MASK and previous is not None:
            update[name] = getattr(previous, name)
            continue
        cleaned = text.normalise(value, field, required=name == "rationale_md")
        text.refuse_cid_patterns(cleaned, field)
        update[name] = cleaned
    return content.model_copy(update=update)


def _changed_fields(
    content: BreachAssessmentContent, previous: BreachAssessmentContent | None
) -> list[JsonValue]:
    now_json = records.content_json(content)
    before = {} if previous is None else records.content_json(previous)
    return [k for k in sorted(now_json) if before.get(k) != now_json[k]]


def suggestion_of(
    privacy: CompiledPrivacy, content: BreachAssessmentContent
) -> method.Suggestion | None:
    if content.likelihood is None or content.severity is None:
        return None
    return method.suggest_rating(
        privacy, content.likelihood, content.severity, content.data_categories
    )


async def update_assessment(
    session: AsyncSession,
    principal: Principal,
    breach: Breach,
    body: BreachAssessmentUpdate,
    now: datetime,
    privacy: CompiledPrivacy,
) -> None:
    """Writes a new revision of the assessment. A sign-off lapses with it and stays in
    history (PD1)."""
    authorize(principal, Action.BREACH_ASSESS, breach.ticket.resource)
    if breach.state not in EDITABLE_STATES:
        raise conflict(
            "assessment_locked",
            "The assessment is fixed once the breach is being notified",
        )
    current = await records.current_revision(session, breach.id)
    number = 0 if current is None else current.number
    if body.base_revision != number:
        raise conflict(
            "stale_revision",
            "The assessment changed since you read it",
            currentRevision=number,
        )
    previous = None if current is None else current.content
    content = _clean_content(principal, breach, body.content, previous)
    unknown = method.unknown_entries(
        privacy, data_categories=content.data_categories, likely_harms=content.likely_harms
    )
    if unknown:
        raise ApiError(
            422,
            ErrorCode.VALIDATION_FAILED,
            "Not in the vocabularies of the privacy configuration",
            {"field": "content", "reason": "unknown_vocabulary_entry", "entries": list(unknown)},
        )
    sha = records.content_sha256(content)
    if current is not None and current.row.sha256 == sha:
        return
    row = breach.ticket.row
    raised: Classification | None = None
    if (
        method.classification_for(privacy, content.data_categories) is Classification.CID
        and row.classification is not Classification.CID
    ):
        if rank(_breach_clearance(principal)) < rank(Classification.CID):
            raise ApiError(
                403,
                ErrorCode.FORBIDDEN,
                "Client-identifying data makes the breach cid: a cid-cleared person assesses it",
                {"reason": "classification_above_clearance"},
            )
        raised = Classification.CID
    await ensure_caller(session, principal)
    session.add(
        RevisionRow(
            ticket_id=breach.id,
            revision=number + 1,
            content=dict(records.content_json(content)),
            sha256=sha,
            assessed_by=principal.user_id,
            assessed_at=now,
        )
    )
    from_state = row.state
    if raised is not None:
        row.classification = raised
    if row.state == "signed_off":
        row.state = "assessing"
    row.updated_at = now
    await session.flush()
    suggestion = suggestion_of(privacy, content)
    below = (
        suggestion is not None
        and content.risk_rating is not None
        and rating_rank(content.risk_rating) < rating_rank(suggestion.rating)
    )
    payload: dict[str, JsonValue] = {
        "verb": "assessed",
        "object": f"the breach (revision {number + 1})",
        "revision": number + 1,
        "sha256": sha,
        "fields": _changed_fields(content, previous),
        "riskRating": None if content.risk_rating is None else content.risk_rating.value,
        "suggestedRating": None if suggestion is None else suggestion.rating.value,
        "belowSuggestion": below,
        "rationaleSha256": events.sha256(content.rationale_md),
    }
    if raised is not None:
        payload["classification"] = raised.value
    if row.state != from_state:
        payload |= {"fromState": from_state, "toState": row.state}
    events.emit(session, events.ASSESSED, breach.id, principal.user_id, payload)


def _hints(
    privacy: CompiledPrivacy, content: BreachAssessmentContent, parent: TicketFacts | None
) -> tuple[list[str], list[Jurisdiction]]:
    """Suggestions from the parent's graph (PD2), never applied without a person:
    ``credential_theft`` suggests ``credentials``, mail entities ``contact``, ``cid_affected``
    ``client_identifying``, ``eu_entity_affected`` the EU controllers' jurisdictions."""
    if parent is None:
        return [], []
    found = detect(parent)
    categories: list[str] = []
    if Signal.CREDENTIAL_THEFT in found:
        categories.append("credentials")
    if any(e.kind is EntityKind.MAIL for e in parent.entities):
        categories.append("contact")
    if Signal.CID_AFFECTED in found:
        categories.append("client_identifying")
    vocabulary = privacy.breach.data_categories
    hinted = [c for c in categories if c in vocabulary and c not in content.data_categories]
    jurisdictions: list[Jurisdiction] = []
    if Signal.EU_ENTITY_AFFECTED in found:
        for owner in privacy.breach.controllers.values():
            j = owner.jurisdiction
            if j is not None and j in EU_MEMBER_STATES and j not in jurisdictions:
                jurisdictions.append(j)
    return hinted, [j for j in jurisdictions if j not in content.subject_jurisdictions]


CONTENT_MASKED: Final = {
    "consequences_md": BreachAssessmentMaskedField.CONTENT_CONSEQUENCES_MD,
    "measures_md": BreachAssessmentMaskedField.CONTENT_MEASURES_MD,
    "rationale_md": BreachAssessmentMaskedField.CONTENT_RATIONALE_MD,
}
"""The ``maskedFields`` name of each of :data:`FREE_TEXT` (AN-079)."""


def _masked_names(
    content: BreachAssessmentContent, sign_off: BreachSignOff | None
) -> list[BreachAssessmentMaskedField]:
    """What :func:`_masked_content` and a masked sign-off replace (AN-079): the free texts
    that hold a value (the rationale always does), the note of a decided sign-off."""
    names = [
        CONTENT_MASKED[name]
        for name in FREE_TEXT
        if name == "rationale_md" or getattr(content, name)
    ]
    if sign_off is not None and sign_off.decided_by is not None:
        names.append(BreachAssessmentMaskedField.SIGN_OFF_NOTE)
    return names


def _masked_content(content: BreachAssessmentContent) -> BreachAssessmentContent:
    update = {
        name: (CID_MASK if getattr(content, name) else "")
        for name in FREE_TEXT
        if name != "rationale_md"
    }
    return content.model_copy(update={**update, "rationale_md": CID_MASK})


async def assessment_view(
    session: AsyncSession,
    principal: Principal,
    breach: Breach,
    privacy: CompiledPrivacy,
    visible: ColumnElement[bool],
    now: datetime,
) -> BreachAssessment:
    current = await records.current_revision(session, breach.id)
    if current is None:
        raise ApiError(404, ErrorCode.NOT_FOUND, "No assessment yet", {"reason": "no_assessment"})
    parent = await _parent(session, principal, breach, now)
    facts = None if parent is None else await ticket_facts(session, parent, visible)
    categories, jurisdictions = _hints(privacy, current.content, facts)
    suggestion = suggestion_of(privacy, current.content)
    sign_off = await records.latest_sign_off(session, breach)
    masked = _masked(principal, breach)
    signed = (
        None
        if sign_off is None
        else sign_off.contract(CID_MASK if masked and sign_off.decisions.last_decided else None)
    )
    shown = BreachAssessment(
        ticket_id=breach.id,
        controller_id=breach.record.controller_id,
        revision=current.number,
        sha256=current.row.sha256,
        content=_masked_content(current.content) if masked else current.content,
        assessed_by=current.row.assessed_by,
        assessed_at=current.row.assessed_at,
        suggested_rating=None if suggestion is None else suggestion.rating,
        suggestion_inputs=[] if suggestion is None else list(suggestion.inputs),
        suggested_data_categories=categories,
        suggested_jurisdictions=jurisdictions,
        sign_off=signed,
        masked_fields=_masked_names(current.content, signed) if masked else [],
    )
    if times.dates_masked(principal, breach):
        return times.assessment(principal, shown)
    return shown


def _refusal(reason: Reason) -> ApiError:
    if reason in CONFLICT_REASONS:
        return conflict(reason.value, "This cannot be decided now")
    if reason is Reason.OUT_OF_SCOPE:
        return not_found()
    return ApiError(403, ErrorCode.FORBIDDEN, "Not permitted", {"reason": reason.value})


def _deciders_only(principal: Principal) -> None:
    """403 before anything about the subject is checked: a caller none of whose roles
    decides (``ticket.decide``) learns nothing of its state (order 404, 403, 409)."""
    rules = active_policy().rules
    if not any(Action.TICKET_DECIDE in rules.get(role, {}) for role in principal.roles):
        raise _refusal(Reason.NO_RULE)


def _note(note: str) -> str:
    cleaned = text.normalise(note, "note", required=False)
    text.refuse_cid_patterns(cleaned, "note")
    return cleaned


async def _decide(
    session: AsyncSession,
    principal: Principal,
    breach: Breach,
    privacy: CompiledPrivacy,
    step: BreachStep,
    subject_id: str,
    author_id: str,
    body: BreachDecision,
    now: datetime,
) -> Outcome:
    """Fill the open step of one subject. Writes the decision, and the next step when one
    follows; the caller emits the one event."""
    decided = await records.decisions(session, STEP_SUBJECT[step], subject_id)
    if decided.pending is None:
        raise conflict(Reason.NOT_WAITING.value, "Nothing waits for a decision")
    team = controller_team(privacy, breach.record.controller_id)
    verdict = may_decide_breach(
        principal,
        breach.ticket.resource,
        step=step,
        controller_id=breach.record.controller_id,
        dpo_team_id=team,
        author_id=author_id,
        approvals=decided.records,
    )
    return await _fill(
        session,
        principal,
        breach,
        step,
        STEP_SUBJECT[step],
        subject_id,
        decided,
        verdict,
        body,
        now,
    )


async def _fill(
    session: AsyncSession,
    principal: Principal,
    breach: Breach,
    step: BreachStep,
    subject_type: ApprovalSubjectType,
    subject_id: str,
    decided: records.Decisions,
    verdict: Decision,
    body: BreachDecision,
    now: datetime,
) -> Outcome:
    """Write the decision of the open step after ``verdict`` (the policy's), and the next
    step of ``step``'s requirement when one follows."""
    pending = decided.pending
    if pending is None:
        raise conflict(Reason.NOT_WAITING.value, "Nothing waits for a decision")
    if not verdict:
        raise _refusal(verdict.reason)
    if principal.user_id == pending.requested_by:
        raise _refusal(Reason.SELF_APPROVAL)
    note = _note(body.note)
    await ensure_caller(session, principal)
    pending.approver_id = principal.user_id
    pending.decision = body.decision
    pending.decided_at = now
    pending.note = note
    await session.flush()
    if body.decision is ApprovalDecision.REJECT:
        return Outcome.REJECTED
    requirement = breach_requirement(breach.record.controller_id, step)
    filled = (*decided.records, ApprovalRecord(pending.step, principal.user_id, approved=True))
    following = None if requirement is None else next_step(requirement, filled)
    if following is None:
        return Outcome.APPROVED
    session.add(
        ApprovalRow(
            subject_type=subject_type,
            subject_id=subject_id,
            step=following,
            requested_by=pending.requested_by,
            approver_group_id=pending.approver_group_id,
        )
    )
    await session.flush()
    return Outcome.STEP


def _decision_payload(
    body: BreachDecision, outcome: Outcome, **extra: JsonValue
) -> dict[str, JsonValue]:
    payload: dict[str, JsonValue] = {
        "decision": body.decision.value,
        "outcome": outcome.value,
        "sha256": body.sha256,
        **extra,
    }
    if body.note:
        payload["noteSha256"] = events.sha256(body.note)
    return payload


def _require_steps(privacy: CompiledPrivacy, breach: Breach) -> str:
    """The DPO team, when the ``rbac`` steps of the controller name it (else 409
    ``breach_steps_mismatch``: a request nobody may decide is never opened)."""
    team = controller_team(privacy, breach.record.controller_id)
    if not steps_match(breach.record.controller_id, team):
        raise conflict(
            Reason.BREACH_STEPS_MISMATCH.value,
            "The rbac breach steps do not name this controller's DPO team",
        )
    return team


async def request_sign_off(
    session: AsyncSession,
    principal: Principal,
    breach: Breach,
    body: BreachSignOffRequest,
    privacy: CompiledPrivacy,
) -> None:
    authorize(principal, Action.BREACH_ASSESS, breach.ticket.resource)
    if breach.state != "assessing":
        raise conflict("not_assessing", "A sign-off is asked while the breach is assessing")
    current = await records.current_revision(session, breach.id)
    if current is None or current.number != body.revision:
        raise conflict(
            "stale_revision",
            "Ask for the sign-off of the current revision",
            currentRevision=0 if current is None else current.number,
        )
    if current.row.sha256 != body.sha256:
        raise conflict("hash_mismatch", "The revision's hash is another one")
    parts = missing_parts(current.content)
    fields = missing_for_sign_off(current.content)
    if parts or fields:
        raise conflict(
            "assessment_incomplete",
            "Complete the assessment before asking for the sign-off",
            missingParts=[p.value for p in parts],
            missingFields=list(fields),
        )
    team = _require_steps(privacy, breach)
    subject_id = breach_subject_id(breach.id, current.number)
    decided = await records.decisions(session, ApprovalSubjectType.BREACH_ASSESSMENT, subject_id)
    if decided.pending is not None:
        return
    if decided.requested:
        raise conflict(
            "revision_already_decided",
            "This revision was decided; save a new revision to ask again",
        )
    await ensure_caller(session, principal)
    session.add(
        ApprovalRow(
            subject_type=ApprovalSubjectType.BREACH_ASSESSMENT,
            subject_id=subject_id,
            step=1,
            requested_by=principal.user_id,
            approver_group_id=team,
        )
    )
    await session.flush()
    events.emit(
        session,
        events.SIGN_OFF_REQUESTED,
        breach.id,
        principal.user_id,
        {
            "verb": "asked",
            "object": f"the DPO to sign off the assessment (revision {current.number})",
            "revision": current.number,
            "sha256": current.row.sha256,
            "approverGroupId": team,
        },
    )


async def decide_sign_off(
    session: AsyncSession,
    principal: Principal,
    breach: Breach,
    body: BreachDecision,
    now: datetime,
    privacy: CompiledPrivacy,
) -> None:
    _deciders_only(principal)
    latest = await records.latest_sign_off(session, breach)
    if latest is None:
        raise conflict(Reason.NOT_WAITING.value, "No sign-off was asked")
    if latest.status is BreachApprovalStatus.LAPSED:
        raise conflict("sign_off_lapsed", "The assessment changed since the sign-off was asked")
    if latest.status is not BreachApprovalStatus.PENDING:
        raise conflict(Reason.ALREADY_DECIDED.value, "The sign-off is decided")
    if body.sha256 != latest.revision.row.sha256:
        raise conflict("hash_mismatch", "You reviewed another revision")
    number = latest.revision.number
    outcome = await _decide(
        session,
        principal,
        breach,
        privacy,
        BreachStep.ASSESSMENT,
        breach_subject_id(breach.id, number),
        latest.revision.row.assessed_by,
        body,
        now,
    )
    row = breach.ticket.row
    payload = _decision_payload(body, outcome, revision=number)
    if outcome is Outcome.APPROVED:
        row.state = "signed_off"
        row.updated_at = now
        payload |= {"fromState": "assessing", "toState": "signed_off"}
        event, verb = events.SIGNED_OFF, "signed off"
    elif outcome is Outcome.REJECTED:
        event, verb = events.SIGN_OFF_REJECTED, "rejected"
    else:
        event, verb = events.SIGN_OFF_STEP_APPROVED, "approved a step of"
    await session.flush()
    payload |= {"verb": verb, "object": f"the breach assessment (revision {number})"}
    events.emit(session, event, breach.id, principal.user_id, payload)


async def _personal_values(
    session: AsyncSession,
    principal: Principal,
    breach: Breach,
    visible: ColumnElement[bool],
    now: datetime,
) -> set[str]:
    graphs = [await ticket_facts(session, breach.ticket, visible)]
    parent = await _parent(session, principal, breach, now)
    if parent is not None:
        graphs.append(await ticket_facts(session, parent, visible))
    return text.personal_values(graphs)


def _decided_by(
    status: BreachApprovalStatus, decided: records.Decisions
) -> tuple[str | None, datetime | None]:
    if status not in {BreachApprovalStatus.APPROVED, BreachApprovalStatus.REJECTED}:
        return None, None
    last = decided.last_decided
    return (None, None) if last is None else (last.approver_id, last.decided_at)


def draft_contract(
    row: BreachDraftRow,
    status: BreachApprovalStatus,
    decided: records.Decisions,
    *,
    masked: bool,
) -> BreachDraft:
    by, at = _decided_by(status, decided)
    return BreachDraft(
        id=str(row.id),
        ticket_id=row.ticket_id,
        regime_id=row.regime_id,
        rule_id=row.rule_id,
        text_md=CID_MASK if masked else row.text_md,
        sha256=row.sha256,
        cid_removed=row.cid_removed,
        assessment_revision=row.assessment_revision,
        author_id=row.author_id,
        created_at=row.created_at,
        status=status,
        decided_by=by,
        decided_at=at,
        masked_fields=[BreachDraftMaskedField.TEXT_MD] if masked else [],
    )


def notice_contract(
    row: BreachNoticeRow,
    status: BreachApprovalStatus,
    decided: records.Decisions,
    *,
    masked: bool,
) -> BreachNotice:
    by, at = _decided_by(status, decided)
    sections = records.notice_sections(row)
    if masked:
        sections = [s.model_copy(update={"text_md": CID_MASK}) for s in sections]
    sent = None
    if (
        row.sent_at is not None
        and row.sent_channel is not None
        and row.sent_recipient_count is not None
        and row.sent_mailing_reference is not None
    ):
        sent = BreachNoticeSent(
            channel=NoticeChannel(row.sent_channel),
            recipient_count=row.sent_recipient_count,
            sent_at=row.sent_at,
            mailing_reference=CID_MASK if masked else row.sent_mailing_reference,
        )
    return BreachNotice(
        id=str(row.id),
        ticket_id=row.ticket_id,
        template_id=row.template_id,
        sections=sections,
        sha256=row.sha256,
        assessment_revision=row.assessment_revision,
        author_id=row.author_id,
        created_at=row.created_at,
        status=status,
        decided_by=by,
        decided_at=at,
        sent=sent,
        confirmed_by=row.sent_confirmed_by if sent is not None else None,
        masked_fields=_notice_masked(sent) if masked else [],
    )


def _notice_masked(sent: BreachNoticeSent | None) -> list[BreachNoticeMaskedField]:
    """What a masked notice replaced (AN-079): every section's text, the mailing reference
    once the notice is sent."""
    names = [BreachNoticeMaskedField.SECTIONS_TEXT_MD]
    if sent is not None:
        names.append(BreachNoticeMaskedField.SENT_MAILING_REFERENCE)
    return names


async def draft_view(
    session: AsyncSession, principal: Principal, breach: Breach, row: BreachDraftRow
) -> BreachDraft:
    records.check_draft(row)
    status, decided = await records.draft_status(
        session, row, await records.revision_number(session, breach.id)
    )
    shown = draft_contract(row, status, decided, masked=_masked(principal, breach))
    return times.draft(principal, shown) if times.dates_masked(principal, breach) else shown


async def notice_view(
    session: AsyncSession, principal: Principal, breach: Breach, row: BreachNoticeRow
) -> BreachNotice:
    status, decided = await records.notice_status(
        session, row, await records.revision_number(session, breach.id)
    )
    shown = notice_contract(row, status, decided, masked=_masked(principal, breach))
    return times.notice(principal, shown) if times.dates_masked(principal, breach) else shown


async def _require_assessment(session: AsyncSession, breach: Breach) -> records.Revision:
    current = await records.current_revision(session, breach.id)
    if current is None:
        raise conflict("no_assessment", "Write the assessment first: drafts are written from it")
    return current


async def create_draft(
    session: AsyncSession,
    principal: Principal,
    breach: Breach,
    body: BreachDraftCreate,
    now: datetime,
    catalog: Catalog,
    visible: ColumnElement[bool],
    privacy: CompiledPrivacy,
) -> BreachDraftRow:
    authorize(principal, Action.BREACH_DRAFT, breach.ticket.resource)
    _closed_or_open(breach)
    doc = await regime_for_reporting(session, catalog, body.regime_id, breach.ticket)
    if not is_privacy_regime(doc):
        raise text.invalid("regimeId", "not_a_privacy_regime", "Not a data-protection regime")
    if body.rule_id not in doc.rule_ids():
        raise text.invalid("ruleId", "unknown_rule", f"Regime {doc.id} has no rule {body.rule_id}")
    current = await _require_assessment(session, breach)
    team = _require_steps(privacy, breach)
    values = await _personal_values(session, principal, breach, visible, now)
    stored, removed = text.stored_text(body.text_md, "textMd", values)
    await ensure_caller(session, principal)
    row = BreachDraftRow(
        ticket_id=breach.id,
        regime_id=doc.id,
        rule_id=body.rule_id,
        text_md=stored,
        sha256=records.draft_sha256(doc.id, body.rule_id, stored),
        cid_removed=removed,
        assessment_revision=current.number,
        author_id=principal.user_id,
        created_at=_ordered_within_one_transaction(),
    )
    session.add(row)
    await session.flush()
    session.add(
        ApprovalRow(
            subject_type=ApprovalSubjectType.BREACH_DRAFT,
            subject_id=str(row.id),
            step=1,
            requested_by=principal.user_id,
            approver_group_id=team,
        )
    )
    await session.flush()
    await session.refresh(row)
    rule = next(r for r in doc.regime.deadlines if r.id == body.rule_id)
    events.emit(
        session,
        events.DRAFT_CREATED,
        breach.id,
        principal.user_id,
        {
            "verb": "drafted",
            "object": f"the {rule.name} for {doc.regime.authority}"[:500],
            "draftId": str(row.id),
            "regimeId": doc.id,
            "ruleId": body.rule_id,
            "sha256": row.sha256,
            "cidRemoved": removed,
            "assessmentRevision": current.number,
        },
    )
    return row


def _pending_subject(
    status: BreachApprovalStatus, body: BreachDecision, sha256: str, what: str
) -> None:
    if status is BreachApprovalStatus.LAPSED:
        raise conflict(f"{what}_lapsed", f"The assessment changed since the {what} was written")
    if status is not BreachApprovalStatus.PENDING:
        raise conflict(Reason.ALREADY_DECIDED.value, f"The {what} is decided")
    if body.sha256 != sha256:
        raise conflict("hash_mismatch", f"You reviewed another {what}")


async def decide_draft(
    session: AsyncSession,
    principal: Principal,
    breach: Breach,
    row: BreachDraftRow,
    body: BreachDecision,
    now: datetime,
    privacy: CompiledPrivacy,
) -> None:
    _deciders_only(principal)
    records.check_draft(row)
    status, _ = await records.draft_status(
        session, row, await records.revision_number(session, breach.id)
    )
    _pending_subject(status, body, row.sha256, "draft")
    outcome = await _decide(
        session, principal, breach, privacy, BreachStep.DRAFT, str(row.id), row.author_id, body, now
    )
    event = {
        Outcome.APPROVED: events.DRAFT_APPROVED,
        Outcome.REJECTED: events.DRAFT_REJECTED,
        Outcome.STEP: events.DRAFT_STEP_APPROVED,
    }[outcome]
    verb = {Outcome.APPROVED: "approved", Outcome.REJECTED: "rejected"}.get(
        outcome, "approved a step of"
    )
    events.emit(
        session,
        event,
        breach.id,
        principal.user_id,
        {
            "verb": verb,
            "object": "an authority notification draft",
            **_decision_payload(
                body, outcome, draftId=str(row.id), regimeId=row.regime_id, ruleId=row.rule_id
            ),
        },
    )


def _missing(
    privacy: CompiledPrivacy, template_id: str, sections: Iterable[BreachNoticeSectionText]
) -> list[str]:
    found = method.missing_sections(privacy, template_id, [s.section for s in sections])
    if found is None:
        raise text.invalid("templateId", "unknown_template", "Unknown notice template")
    return [s.value for s in found]


async def create_notice(
    session: AsyncSession,
    principal: Principal,
    breach: Breach,
    body: BreachNoticeCreate,
    now: datetime,
    visible: ColumnElement[bool],
    privacy: CompiledPrivacy,
) -> BreachNoticeRow:
    authorize(principal, Action.BREACH_NOTICE, breach.ticket.resource)
    _closed_or_open(breach)
    missing = _missing(privacy, body.template_id, body.sections)
    current = await _require_assessment(session, breach)
    team = _require_steps(privacy, breach)
    values = await _personal_values(session, principal, breach, visible, now)
    sections: list[BreachNoticeSectionText] = []
    for index, section in enumerate(body.sections):
        stored, _ = text.stored_text(section.text_md, f"sections.{index}.textMd", values)
        sections.append(BreachNoticeSectionText(section=section.section, text_md=stored))
    await ensure_caller(session, principal)
    row = BreachNoticeRow(
        ticket_id=breach.id,
        template_id=body.template_id,
        sections=[dict(s.model_dump(mode="json", by_alias=True)) for s in sections],
        sha256=records.notice_sha256(body.template_id, sections),
        assessment_revision=current.number,
        author_id=principal.user_id,
        created_at=_ordered_within_one_transaction(),
    )
    session.add(row)
    await session.flush()
    session.add(
        ApprovalRow(
            subject_type=ApprovalSubjectType.BREACH_NOTICE,
            subject_id=str(row.id),
            step=1,
            requested_by=principal.user_id,
            approver_group_id=team,
        )
    )
    await session.flush()
    await session.refresh(row)
    events.emit(
        session,
        events.NOTICE_CREATED,
        breach.id,
        principal.user_id,
        {
            "verb": "drafted",
            "object": "a notice to the persons concerned",
            "noticeId": str(row.id),
            "templateId": body.template_id,
            "sha256": row.sha256,
            "missingSections": [*missing],
            "assessmentRevision": current.number,
        },
    )
    return row


async def decide_notice(
    session: AsyncSession,
    principal: Principal,
    breach: Breach,
    row: BreachNoticeRow,
    body: BreachDecision,
    now: datetime,
    privacy: CompiledPrivacy,
) -> None:
    _deciders_only(principal)
    sections = records.notice_sections(row)
    status, _ = await records.notice_status(
        session, row, await records.revision_number(session, breach.id)
    )
    _pending_subject(status, body, row.sha256, "notice")
    if body.decision is ApprovalDecision.APPROVE:
        missing = _missing(privacy, row.template_id, sections)
        if missing:
            raise conflict(
                "notice_section_missing",
                "A notice without every required section is never approved",
                missingSections=list(missing),
            )
    outcome = await _decide(
        session,
        principal,
        breach,
        privacy,
        BreachStep.NOTICE,
        str(row.id),
        row.author_id,
        body,
        now,
    )
    event = {
        Outcome.APPROVED: events.NOTICE_APPROVED,
        Outcome.REJECTED: events.NOTICE_REJECTED,
        Outcome.STEP: events.NOTICE_STEP_APPROVED,
    }[outcome]
    verb = {Outcome.APPROVED: "approved", Outcome.REJECTED: "rejected"}.get(
        outcome, "approved a step of"
    )
    events.emit(
        session,
        event,
        breach.id,
        principal.user_id,
        {
            "verb": verb,
            "object": "a notice to the persons concerned",
            **_decision_payload(body, outcome, noticeId=str(row.id)),
        },
    )


async def record_sent(
    session: AsyncSession,
    principal: Principal,
    breach: Breach,
    row: BreachNoticeRow,
    body: BreachNoticeSent,
    now: datetime,
) -> None:
    """What the bank's client communication confirmed: channel, count, time, reference.
    Never the recipients (Q3 A)."""
    authorize(principal, Action.BREACH_NOTICE, breach.ticket.resource)
    _closed_or_open(breach)
    records.notice_sections(row)
    if row.sent_at is not None:
        raise conflict("notice_already_sent", "The sending of this notice is recorded")
    status, decided = await records.notice_status(
        session, row, await records.revision_number(session, breach.id)
    )
    if status is not BreachApprovalStatus.APPROVED:
        raise conflict("notice_not_approved", "Only an approved notice is sent")
    approved_at = decided.last_decided.decided_at if decided.last_decided is not None else None
    if body.sent_at > now + CLOCK_SKEW:
        raise text.invalid("sentAt", "in_the_future", "A sending cannot lie in the future")
    if approved_at is not None and body.sent_at < approved_at:
        raise text.invalid(
            "sentAt", "sent_before_approval", "A notice is sent only after its approval"
        )
    reference = text.normalise(body.mailing_reference, "mailingReference")
    text.refuse_cid_patterns(reference, "mailingReference")
    await ensure_caller(session, principal)
    row.sent_channel = body.channel.value
    row.sent_recipient_count = body.recipient_count
    row.sent_at = body.sent_at
    row.sent_mailing_reference = reference
    row.sent_confirmed_by = principal.user_id
    row.sent_recorded_at = now
    await session.flush()
    events.emit(
        session,
        events.NOTICE_RECORDED,
        breach.id,
        principal.user_id,
        {
            "verb": "recorded",
            "object": f"a notice as sent to {body.recipient_count} persons",
            "noticeId": str(row.id),
            "channel": body.channel.value,
            "recipientCount": body.recipient_count,
            "sentAt": body.sent_at.isoformat(),
            "mailingReferenceSha256": events.sha256(reference),
        },
    )


async def list_drafts(
    session: AsyncSession, principal: Principal, breach: Breach
) -> list[BreachDraft]:
    """Newest first, at most ``MAX_BREACH_RECORDS``."""
    latest = await records.revision_number(session, breach.id)
    masked = _masked(principal, breach)
    dates_masked = times.dates_masked(principal, breach)
    found: list[BreachDraft] = []
    for row in await records.drafts_of(session, breach.id, newest_first=True):
        records.check_draft(row)
        status, decided = await records.draft_status(session, row, latest)
        shown = draft_contract(row, status, decided, masked=masked)
        found.append(times.draft(principal, shown) if dates_masked else shown)
    return found


async def list_notices(
    session: AsyncSession, principal: Principal, breach: Breach
) -> list[BreachNotice]:
    """Newest first, at most ``MAX_BREACH_RECORDS``."""
    latest = await records.revision_number(session, breach.id)
    masked = _masked(principal, breach)
    dates_masked = times.dates_masked(principal, breach)
    found: list[BreachNotice] = []
    for row in await records.notices_of(session, breach.id, newest_first=True):
        status, decided = await records.notice_status(session, row, latest)
        shown = notice_contract(row, status, decided, masked=masked)
        found.append(times.notice(principal, shown) if dates_masked else shown)
    return found
