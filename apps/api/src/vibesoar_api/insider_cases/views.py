"""What leaves the module: the case, its requests, activity and evidence as contract models,
every text through the pseudonymising serializer (``pseudonyms``) unless the reader holds
an active reveal (IR4). Nothing else of this module returns case data."""

from collections.abc import Mapping, Sequence
from datetime import datetime

from pydantic import JsonValue, TypeAdapter

from vibesoar_api.insider_cases.files import DEFAULT_LABEL, FileRead
from vibesoar_api.insider_cases.pseudonyms import Pseudonymiser
from vibesoar_api.insider_cases.records import Case
from vibesoar_contracts.enums import ActivityKind, ApprovalDecision, Classification
from vibesoar_contracts.insider import (
    MAX_CASE_REQUESTS,
    MAX_REVEAL_FILE_READS,
    CaseRequestStatus,
    CollectionRequest,
    InsiderActivityEntry,
    InsiderAttachment,
    InsiderCase,
    InsiderCaseTrigger,
    InsiderClassificationRaise,
    InsiderEvidenceSection,
    InsiderEvidenceSignal,
    InsiderExtension,
    InsiderOutcome,
    InsiderOutcomeKind,
    InsiderRaiseSource,
    InsiderTriggerKind,
    RevealFileRead,
    RevealGrant,
    RevealRequest,
    RevealStatus,
    StartApproval,
    TicketStub,
)
from vibesoar_contracts.tickets import INSIDER_CASE_TITLE
from vibesoar_db.models import (
    ActivityEntry,
    CommentAttachment,
    ContextSection,
    InsiderCaseRaise,
    InsiderCollection,
    InsiderReveal,
    InsiderStartApproval,
    Signal,
)
from vibesoar_db.models import InsiderExtension as ExtensionRow
from vibesoar_markdown import deny_all, render
from vibesoar_policy import CID_MASK

_DATA: TypeAdapter[dict[str, JsonValue]] = TypeAdapter(dict[str, JsonValue])
MASKED_TEXT = CID_MASK
"""What a reader not cleared for the case's classification reads instead of free text."""
MASKED_REASON = f"{CID_MASK} Readable with the case's clearance only."
"""The same for a text the contract wants at least 20 characters long (a trigger's summary,
a reason, a rationale: ``Justification``): it starts with the marker (AN-090). Every masked
text comes with its object's ``masked`` flag (AN-063): clients read the flag, never the
marker, which stays for API clients that read the text."""


class View:
    """How one reader sees one case: through ``serializer`` (``None`` for a reveal holder:
    the stored, already pseudonymised text), masked when not cleared. ``labels`` names the
    case's files for every reader, a reveal holder included (AN-061): a file is always
    called by its pseudonymised name, in the evidence list, the download link, the
    download's activity entry and the reveal's use."""

    def __init__(
        self,
        case: Case,
        serializer: Pseudonymiser | None,
        *,
        cleared: bool,
        decides: bool = False,
        labels: Pseudonymiser | None = None,
    ) -> None:
        self.case = case
        self.serializer = serializer
        self.cleared = cleared
        self.decides = decides
        self.labels = labels if labels is not None else serializer

    def text(self, value: str) -> str:
        if self.masks_text(value):
            return MASKED_TEXT
        if not self.cleared:
            return ""
        return value if self.serializer is None else self.serializer.text(value)

    def masks_text(self, value: str | None) -> bool:
        """``text`` answers the marker in place of ``value``: the object's ``masked`` flag."""
        return not self.cleared and bool(value)

    def plain(self, value: str) -> str:
        """The texts a decision rests on (the trigger's summary, the reasons, the outcome):
        pseudonymised, and for a reader not cleared for the case's classification masked
        like every other free text (NFR-07, AN-090), except for HR and Legal (``decides``):
        ADR 0029 IR5 has them decide on the trigger and the reason."""
        if self.masks_plain(value):
            return MASKED_REASON
        if not self.cleared and not self.decides:
            return ""
        return value if self.serializer is None else self.serializer.text(value)

    def masks_plain(self, value: str | None) -> bool:
        """``plain`` answers the marker in place of ``value``: the object's ``masked`` flag."""
        return not self.cleared and not self.decides and bool(value)

    def reference(self, value: str) -> str:
        """A reference of another system (the trigger's, HR's, Legal's): an identifier,
        never masked, pseudonymised like every text."""
        return value if self.serializer is None else self.serializer.text(value)

    def ref(self, entity_id: str) -> str:
        return entity_id if self.serializer is None else self.serializer.ref(entity_id)

    def label(self, file_name: str) -> str:
        """A file's name, pseudonymised for every reader (masked when not cleared: the
        object's ``masked`` flag is ``not cleared``)."""
        if not self.cleared:
            return MASKED_TEXT
        return label(self.labels, file_name)


def label(labels: Pseudonymiser | None, file_name: str) -> str:
    """The pseudonymised name of a file (``file`` when nothing is left of it)."""
    named = file_name if labels is None else labels.text(file_name)
    return named[:120].strip() or DEFAULT_LABEL


def stub(case: Case) -> TicketStub:
    t = case.ticket
    return TicketStub(
        id=t.id,
        type=t.type,
        state=t.state,
        assignment_group_id=t.assignment_group_id,
        created_at=t.created_at,
        review_at=case.record.review_at,
        title=INSIDER_CASE_TITLE,
    )


def trigger(view: View) -> InsiderCaseTrigger:
    r = view.case.record
    return InsiderCaseTrigger(
        kind=InsiderTriggerKind(r.trigger_kind),
        reference=view.reference(r.trigger_reference or ""),
        summary=view.plain(r.trigger_summary or ""),
        masked=view.masks_plain(r.trigger_summary),
    )


def outcome(view: View) -> InsiderOutcome | None:
    r = view.case.record
    if r.outcome_kind is None or r.outcome_recorded_by is None or r.outcome_recorded_at is None:
        return None
    return InsiderOutcome(
        kind=InsiderOutcomeKind(r.outcome_kind),
        reference=None if r.outcome_reference is None else view.reference(r.outcome_reference),
        rationale=None if r.outcome_rationale is None else view.plain(r.outcome_rationale),
        recorded_by=r.outcome_recorded_by,
        recorded_at=r.outcome_recorded_at,
        receiving_reference=(
            None if r.receiving_reference is None else view.reference(r.receiving_reference)
        ),
        receiving_recorded_on=r.receiving_recorded_on,
        masked=view.masks_plain(r.outcome_rationale),
    )


def grant(case: Case, user_id: str, now: datetime) -> RevealGrant | None:
    for reveal in case.active_reveals(now):
        if user_id in {reveal.requested_by, *reveal.readers} and reveal.expires_at is not None:
            approvers = [r.approver_id for r in case.records(reveal.id) if r.approved]
            return RevealGrant(
                reveal_id=str(reveal.id), expires_at=reveal.expires_at, approved_by=approvers[:2]
            )
    return None


def insider_case(
    view: View,
    now: datetime,
    *,
    user_id: str,
    earlier: list[str],
    holds: list[str],
    file_reads: Mapping[str, Sequence[FileRead]] | None = None,
) -> InsiderCase:
    case = view.case
    t = case.ticket
    description = view.text(t.description_md)
    return InsiderCase(
        ticket_id=t.id,
        pseudonym=case.pseudonym,
        state=t.state,
        classification=t.classification,
        assignment_group_id=t.assignment_group_id,
        assignee_id=t.assignee_id,
        description_md=description,
        description_html=render(description, deny_all) if description else "",
        trigger=trigger(view),
        legal_entity_id=case.record.legal_entity_id,
        opened_by=case.record.opened_by,
        opened_at=case.record.opened_at,
        review_at=case.record.review_at,
        review_overdue=overdue(case, now),
        outcome=outcome(view),
        earlier_cases=earlier,
        legal_hold_ids=holds,
        reveal=grant(case, user_id, now),
        reveals=[
            reveal_request(view, r, (file_reads or {}).get(str(r.id), ()))
            for r in _newest(case.reveals)
        ],
        collections=[collection(view, c) for c in _newest(case.collections)],
        extensions=[extension(view, e) for e in _newest(case.extensions)],
        start_approvals=[start_approval(view, a) for a in _newest(case.starts)],
        classification_raises=[
            classification_raise(view, r) for r in list(reversed(case.raises))[:MAX_CASE_REQUESTS]
        ],
        masked=not view.cleared,
    )


def classification_raise(view: View, row: InsiderCaseRaise) -> InsiderClassificationRaise:
    """A raise of the case's classification (AN-054): the note through the serializer and
    masked for a reader not cleared for the case's classification (it may say why the case
    is ``cid``)."""
    return InsiderClassificationRaise(
        id=str(row.id),
        ticket_id=row.case_id,
        source=InsiderRaiseSource(row.source),
        from_classification=Classification(row.from_classification),
        to_classification=Classification(row.to_classification),
        trigger_ticket_id=row.trigger_ticket_id,
        raised_by=row.raised_by,
        raised_at=row.raised_at,
        note=None if row.note is None else view.text(row.note),
        masked=view.masks_text(row.note),
    )


def _newest[T: (InsiderReveal, InsiderCollection, ExtensionRow, InsiderStartApproval)](
    rows: Sequence[T],
) -> list[T]:
    """The case's requests newest first, at most ``MAX_CASE_REQUESTS`` (AN-025): the same
    readers as the case, each reason through the serializer (``view.plain``), never the
    identity or anything only ``getCaseSubject`` answers."""
    return list(reversed(rows))[:MAX_CASE_REQUESTS]


def overdue(case: Case, now: datetime) -> bool:
    return not case.closed and now >= case.record.review_at


def reveal_request(view: View, row: InsiderReveal, reads: Sequence[FileRead] = ()) -> RevealRequest:
    approvers = [r.approver_id for r in view.case.records(row.id) if r.approved]
    return RevealRequest(
        id=str(row.id),
        ticket_id=row.case_id,
        requested_by=row.requested_by,
        requested_at=row.requested_at,
        reason=view.plain(row.reason),
        readers=list(row.readers),
        duration_days=row.duration_days,
        status=RevealStatus(row.status),
        approved_by=approvers[:2],
        approved_at=row.approved_at,
        expires_at=row.expires_at,
        file_reads=file_reads(view, row, reads),
        masked=view.masks_plain(row.reason),
    )


def file_reads(view: View, row: InsiderReveal, reads: Sequence[FileRead]) -> list[RevealFileRead]:
    """The reveal's use (AN-061), oldest first: only a holder's reads while it ran (what the
    download route allowed; anything else in the outbox is no use of this reveal)."""
    holders = {row.requested_by, *row.readers}
    start, end = row.approved_at, row.expires_at
    if start is None or end is None:
        return []
    return [
        RevealFileRead(
            attachment_id=r.attachment_id,
            file_name=view.label(r.file_name),
            sha256=r.sha256,
            read_by=r.read_by,
            read_at=r.read_at,
            masked=not view.cleared,
        )
        for r in reads
        if r.read_by in holders and start <= r.read_at < end
    ][:MAX_REVEAL_FILE_READS]


def collection(view: View, row: InsiderCollection) -> CollectionRequest:
    return CollectionRequest(
        id=str(row.id),
        ticket_id=row.case_id,
        sources=list(row.sources),
        window_start=row.window_start,
        window_end=row.window_end,
        reason=view.plain(row.reason or ""),
        requested_by=row.requested_by,
        requested_at=row.requested_at,
        status=CaseRequestStatus(row.status),
        decided_by=row.decided_by,
        decided_at=row.decided_at,
        masked=view.masks_plain(row.reason),
    )


def extension(view: View, row: ExtensionRow) -> InsiderExtension:
    return InsiderExtension(
        id=str(row.id),
        ticket_id=row.case_id,
        days=row.days,
        reason=view.plain(row.reason or ""),
        requested_by=row.requested_by,
        requested_at=row.requested_at,
        status=CaseRequestStatus(row.status),
        decided_by=row.decided_by,
        decided_at=row.decided_at,
        review_at=row.review_at,
        masked=view.masks_plain(row.reason),
    )


def start_approval(view: View, row: InsiderStartApproval) -> StartApproval:
    """Legal's approval of a whistleblowing case's start (AN-044): no request text; Legal's
    note through the serializer, once decided."""
    note = view.case.decision_note(row.id) if row.status != "requested" else None
    return StartApproval(
        id=str(row.id),
        ticket_id=row.case_id,
        requested_by=row.requested_by,
        requested_at=row.requested_at,
        status=CaseRequestStatus(row.status),
        decided_by=row.decided_by,
        decided_at=row.decided_at,
        note=None if note is None else view.plain(note),
        masked=view.masks_plain(note),
    )


def attachment(view: View, row: CommentAttachment) -> InsiderAttachment:
    return InsiderAttachment(
        id=str(row.id),
        entry_id=str(row.entry_id),
        file_name=view.label(row.file_name),
        media_type=row.media_type,
        kind=row.kind,
        size_bytes=row.size_bytes,
        scan_status=row.scan_status,
        created_by=row.created_by,
        created_at=row.created_at,
        masked=not view.cleared,
    )


def activity(
    view: View, row: ActivityEntry, files: list[CommentAttachment]
) -> InsiderActivityEntry:
    text = view.text(row.text_md)
    return InsiderActivityEntry(
        id=str(row.id),
        ticket_id=row.ticket_id,
        kind=row.kind,
        actor_id=row.actor_id,
        via=row.via,
        text_md=text,
        html=render(text, deny_all) if text else "",
        entity_ref=None if row.entity_ref is None else view.ref(row.entity_ref),
        created_at=row.created_at,
        edited_at=row.edited_at,
        attachments=(
            [attachment(view, f) for f in files]
            if row.kind is ActivityKind.COMMENT and view.cleared
            else []
        ),
        masked=view.masks_text(row.text_md),
    )


def signal(view: View, row: Signal) -> InsiderEvidenceSignal:
    return InsiderEvidenceSignal(
        id=str(row.id),
        source_id=row.source_id,
        kind=row.kind,
        severity=row.severity,
        title=view.text(row.title) or "Signal",
        observed_at=row.observed_at,
        entity_refs=[view.ref(r) for r in row.entity_refs if isinstance(r, str)],
        masked=view.masks_text(row.title),
    )


def section(view: View, row: ContextSection) -> InsiderEvidenceSection:
    stored = _DATA.validate_python(row.data)
    data = stored if view.serializer is None else view.serializer.object(stored)
    return InsiderEvidenceSection(
        kind=row.kind,
        status=row.status,
        source=row.source,
        fetched_at=row.fetched_at,
        data=data,
    )


def approved(decision: ApprovalDecision) -> bool:
    return decision is ApprovalDecision.APPROVE


def at_least_confidential(classification: Classification) -> Classification:
    return (
        Classification.CONFIDENTIAL if classification is Classification.INTERNAL else classification
    )
