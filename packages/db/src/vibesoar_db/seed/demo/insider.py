"""Insider risk cases of the demo bank (AN-026, ADR 0029 IR9).

> Decision support, not legal advice. The ``insider`` guardrails are demo values
> (``validated: false``); the bank's Legal, its DPO and the employee representatives decide.

Four cases, all below the live start and owned by ``insider-risk``, so every state of the
workflow ``insider_case`` is in the demo, plus one UEBA-only incident:

- ``SEC-ITP-48199`` from ``SEC-INC-48198`` (trigger ``dlp_incident``, opened and worked by
  E. Sutter, the ``cid``-cleared investigator, AN-047: a ``cid`` case needs a ``cid``-cleared
  opener, and P. Frei, ``confidential``, follows it as a watcher and reads it masked): a
  reveal requested by E. Sutter, approved by H. Baer (HR) and Y. Lang (Legal), for E. Sutter
  only, 14 days (it has ended since); the legal hold of Legal's reference ``LH-2026-019``
  over the case and its trigger, with the external holds "mailbox", "OneDrive" and
  "device image" confirmed; outcome ``referred_hr``. Classification ``cid``: its trigger's
  evidence is a client list (IR1).
- ``SEC-ITP-48153`` from an HR referral (opened by H. Baer), closed ``no_finding`` 31 days
  before the demo's day (``model.DEMO_DAY``), so the retention sweep
  (``vibesoar.insider.retention``, ``noFindingDays: 30``) deletes its subject link and
  texts on its next run: the deletion shows in the demo.
- ``SEC-ITP-48201`` from a whistleblowing report: ``open``, waiting for Legal's approval
  before it may leave ``open`` (IR2; no such step in this run, ``legal_approval_missing``).
- ``SEC-ITP-48203`` from Legal's request (opened by Y. Lang): ``investigating``.
- ``SEC-INC-48202``: a "possible account compromise" incident opened from the UEBA risk page
  (``openUserRiskCase``, ADR 0029 Q6), resolved on 10-19: never a trigger of a case (IRG1).
  Spec 23 tries.

**Frozen clocks.** Every time is fixed relative to ``model.DEMO_DAY``, never to now.

**Workable or overdue on the day of a demo** (AN-103). A case past its review date
(``reviewAt``, its opening plus ``review.periodDays``) takes no new evidence
(``review_overdue``) until Legal extends it, and the seed writes no extension: twelve
approvals within a day of the opening would teach rubber-stamping, never the bank's IR6.

- ``SEC-ITP-48153``: closed ``no_finding``, so it answers ``case_closed``, never
  ``review_overdue``; its deletion by the retention sweep is its story.
- ``SEC-ITP-48199``: referred to HR, review date 2026-11-25, overdue on purpose: the demo
  shows the overdue state (HR's outcome can still be recorded, no new evidence).
- ``SEC-ITP-48201`` and ``SEC-ITP-48203``: worked by stories (spec 23's whistleblowing
  start, the commenting step of the commit-before-answer sweep). The reset's play keeps
  them workable through the product: P. Frei asks for an extension and M. Kessler approves
  it, each a four-eyes approval with its audit record and notes, only as far as needed and
  never past the 365-day ceiling (``e2e/operators/insiderReviews.ts``). A demo after that
  ceiling needs a fresh seed.

**No alias of a subject** in any text this module writes: the subjects are named by their
entity id in the subject link only. ``SUBJECT_ALIASES`` are every name of the 48198 subject
the directory knows (the same list as AN-022's property test); the seed tests check every
text over them.

**What the table rows cannot write** is written by :func:`link`, after the rows, in the
seed's transaction:

- the subject links, through ``insider_subject_assign`` (``SECURITY DEFINER``, migration
  0050): the only way in, with a random pseudonym per case. The keyed hash
  (``subjectKey``) is an HMAC under a key the seed draws once and forgets, never the API's
  key (NFR-08: the seed has no secrets provider). So a seeded case is never counted as an
  "earlier case" of a later one (the stricter choice: no link between cases the server
  cannot vouch for). A case the sweep has deleted gets no link again;
- the legal hold: its id comes from ``legal_hold_number_seq`` (``LH-<n>``), so it is
  found again by Legal's reference, its orderer and its time, never by a fixed id. The
  hold holds the two tickets and the DLP signal; the Bronze rows and enrichment snapshots
  of a live order (``legal_hold_take``) are not taken, since the seed runs before any
  section exists. Its two activity notes name the hold's id.
"""

import hashlib
import hmac
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Final
from uuid import UUID

from sqlalchemy import select, text
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from vibesoar_contracts.enums import (
    ActivityKind,
    ActivityVisibility,
    ApprovalDecision,
    ApprovalSubjectType,
    Classification,
    Priority,
    TicketType,
)
from vibesoar_contracts.tickets import INSIDER_CASE_TITLE
from vibesoar_db.models import (
    ActivityEntry,
    InsiderCaseRecord,
    LegalHold,
    LegalHoldObject,
    LegalHoldTask,
    Signal,
)
from vibesoar_db.seed.demo.model import (
    DEMO_DAY,
    Assign,
    Comment,
    Created,
    SeedTicket,
    SeedWrite,
    Transition,
    at,
    demo_uuid,
)

type Row = dict[str, object]

OWNING_TEAM: Final = "insider-risk"
TRIGGER: Final = "SEC-INC-48198"
SUBJECT: Final = "user:u10227"
SUBJECT_DEVICE: Final = "device:laptop-zh-0322"
SUBJECT_ALIASES: Final = (
    "u10227",
    "u10227@privatbank.example",
    "Demo Employee C",
    "Demo Employee C (u10227)",
    "user:u10227",
    "LAPTOP-ZH-0322",
    "laptop-zh-0322.corp.privatbank.example",
)
"""Every name of SEC-INC-48198's subject and their device the directory knows (as
``apps/api/tests/insider_cases/conftest.py``): none is in a text of the demo's cases, nor
in SEC-INC-48198's description and comments (ADR 0029 IR9)."""

CH: Final = "example-privatbank-ag"
"""The bank's legal entity in ``config/insider/guardrails.yaml`` version 1 (IRG8)."""
INSIDER_V1_SHA256: Final = "f9d7981830a37c3a758cb052fb48e7765980dd09266cae9c82aa065110764658"
"""``CompiledInsider.sha256()`` of the shipped ``insider`` version 1 (a test compiles it):
the version that opened every seeded case (``insider_cases.config_sha256``)."""
REVIEW_DAYS: Final = 30
"""``review.periodDays`` of version 1 (IR6)."""
REVEAL_DAYS: Final = 14
"""``reveal.defaultDays`` of version 1 (IR5)."""
CASE_PRIORITY: Final = Priority.MEDIUM
"""What ``openInsiderCase`` gives every case (``insider_cases.service.CASE_PRIORITY``)."""

DLP_CASE: Final = "SEC-ITP-48199"
HR_CASE: Final = "SEC-ITP-48153"
WHISTLEBLOWING_CASE: Final = "SEC-ITP-48201"
LEGAL_CASE: Final = "SEC-ITP-48203"
UEBA_INCIDENT: Final = "SEC-INC-48202"
"""The demo's UEBA-only incident (``KNOTS_E2E_UEBA_INCIDENT`` of spec 23, its default)."""

LEGAL_REFERENCE: Final = "LH-2026-019"
"""Legal's reference of the hold (the demo's matter, ADR 0029 IR7)."""
HR_REFERENCE: Final = "HR-ER-2026-114"
"""HR's reference of the referral of SEC-ITP-48199."""
NO_FINDING_CLOSED_AT: Final = DEMO_DAY - timedelta(days=31)
"""SEC-ITP-48153 closed 31 days before the demo's day: one day past ``noFindingDays``."""


@dataclass(frozen=True)
class SeedReveal:
    id: UUID
    requested_by: str
    requested_at: datetime
    reason: str
    hr: tuple[str, datetime, str]
    """The HR step: approver, time, note."""
    legal: tuple[str, datetime, str]
    """The Legal step: approver, time, note."""
    readers: tuple[str, ...] = ()
    """Besides the requester (IR5)."""
    duration_days: int = REVEAL_DAYS

    @property
    def approved_at(self) -> datetime:
        return self.legal[1]

    @property
    def expires_at(self) -> datetime:
        return self.approved_at + timedelta(days=self.duration_days)


@dataclass(frozen=True)
class SeedCase:
    ticket: SeedTicket
    trigger_kind: str
    trigger_reference: str
    trigger_summary: str
    subject: str
    opened_by: str
    opened_at: datetime
    outcome_kind: str | None = None
    outcome_reference: str | None = None
    outcome_rationale: str | None = None
    outcome_recorded_by: str | None = None
    outcome_recorded_at: datetime | None = None
    reveals: tuple[SeedReveal, ...] = ()

    @property
    def trigger_ticket_id(self) -> str | None:
        return self.trigger_reference if self.trigger_kind in TICKET_TRIGGERS else None

    @property
    def review_at(self) -> datetime:
        return self.opened_at + timedelta(days=REVIEW_DAYS)


TICKET_TRIGGERS: Final = frozenset({"dlp_incident", "security_incident"})


def _opened(when: datetime, actor: str, kind: str, *, described: bool = False) -> Created:
    """Worded like ``insider.case_opened``'s note (``insider_cases.events``). ``described``:
    the opener wrote a description, which ``openInsiderCase`` stores after the insert, so
    the case's ``updatedAt`` moves at its opening (:class:`SeedWrite`)."""
    return Created(
        when,
        actor,
        verb="opened this insider risk case",
        object=f"from a trigger of kind {kind.replace('_', ' ')}",
        write=(
            SeedWrite.INSIDER_CASE_OPENED_WITH_DESCRIPTION
            if described
            else SeedWrite.INSIDER_CASE_OPENED
        ),
    )


def _case(
    number: int,
    events: tuple[Created | Assign | Transition | Comment, ...],
    *,
    opener: str,
    classification: Classification = Classification.CONFIDENTIAL,
    description: str = "",
    watchers: tuple[str, ...] = (),
) -> SeedTicket:
    return SeedTicket(
        id=f"SEC-ITP-{number}",
        type=TicketType.INSIDER_CASE,
        title=INSIDER_CASE_TITLE,
        description_md=description,
        priority=CASE_PRIORITY,
        classification=classification,
        group=OWNING_TEAM,
        sla_policy_id=None,
        created_by=opener,
        requester=opener,
        events=events,
        watchers=watchers,
    )


_DLP_OPENED = at(2026, 10, 26, 15, 0)
DLP_REVEAL = SeedReveal(
    id=demo_uuid(DLP_CASE, "reveal", "1"),
    requested_by="esutter",
    requested_at=at(2026, 10, 26, 15, 10),
    reason=(
        "HR has to match the DLP alert against the open notice period file of HR before a "
        "referral; the investigator needs the identity for that one step."
    ),
    hr=("hbaer", at(2026, 10, 26, 16, 30), "Matches the scope of the open HR file."),
    legal=("ylang", at(2026, 10, 27, 8, 45), "Proportionate for the referral, 14 days."),
)
HOLD_ORDERED_AT: Final = at(2026, 10, 26, 15, 20)
HOLD_REASON: Final = (
    "Legal's matter on the client list export requires the evidence of the incident and of "
    "the insider case to be kept until Legal releases it."
)
HOLD_TASKS: Final = (
    ("exchange-online", "mailbox of the case subject", "EXO-LH-2026-019", at(2026, 10, 26, 16, 5)),
    ("onedrive", "OneDrive of the case subject", "ODB-LH-2026-019", at(2026, 10, 26, 16, 10)),
    (
        "forensics",
        "device image of the case subject's laptop",
        "FOR-IMG-2026-0187",
        at(2026, 10, 27, 10, 5),
    ),
)
"""The external holds (ADR 0029 Q8 A): product, object, the product's reference, when
Y. Lang confirmed it. The objects name the pseudonymised subject, never a person."""

DLP_CASE_TICKET = _case(
    48199,
    (
        _opened(_DLP_OPENED, "esutter", "dlp_incident", described=True),
        Assign(_DLP_OPENED, "esutter", "esutter"),
        Transition(at(2026, 10, 26, 15, 5), "esutter", "investigating"),
        Comment(
            at(2026, 10, 27, 10, 20),
            "esutter",
            "The DLP log shows one copy to removable media and no upload. The forensic image "
            "of the device is held under the legal hold; the HR file decides the next step.",
        ),
        Transition(at(2026, 10, 29, 14, 0), "esutter", "referred"),
    ),
    opener="esutter",
    classification=Classification.CID,
    watchers=("pfrei",),
    description=(
        "Opened from the DLP incident: a client list was copied to a private USB device "
        "during the subject's notice period. The case decides whether HR or Legal take it "
        "over; the client data stays in the incident's restricted fields."
    ),
)
"""AN-047: a cid case is opened and worked by a cid-cleared member of the team (ADR 0029 IR1
and IR3 amendment); P. Frei, who works the incident, follows it masked."""
DLP = SeedCase(
    ticket=DLP_CASE_TICKET,
    trigger_kind="dlp_incident",
    trigger_reference=TRIGGER,
    trigger_summary=(
        "The subject copied a client list to a private USB device, per the DLP alert of the "
        "incident (policy: client data on removable media)."
    ),
    subject=SUBJECT,
    opened_by="esutter",
    opened_at=_DLP_OPENED,
    outcome_kind="referred_hr",
    outcome_reference=HR_REFERENCE,
    outcome_recorded_by="esutter",
    outcome_recorded_at=at(2026, 10, 29, 14, 0),
    reveals=(DLP_REVEAL,),
)

_HR_OPENED = at(2026, 9, 1, 10, 0)
HR = SeedCase(
    ticket=_case(
        48153,
        (
            _opened(_HR_OPENED, "hbaer", "hr_referral"),
            Assign(at(2026, 9, 1, 13, 0), "pfrei", "pfrei"),
            Transition(at(2026, 9, 1, 13, 0), "pfrei", "investigating"),
            Transition(NO_FINDING_CLOSED_AT, "pfrei", "closed"),
        ),
        opener="hbaer",
    ),
    trigger_kind="hr_referral",
    trigger_reference="HR-ER-2026-087",
    trigger_summary=(
        "HR's written referral: a team lead reported repeated access to client files outside "
        "the subject's portfolio. The referral's text stays with HR."
    ),
    subject="user:u10291",
    opened_by="hbaer",
    opened_at=_HR_OPENED,
    outcome_kind="no_finding",
    outcome_rationale=(
        "Every access in the logs belonged to the approved portfolio migration of August; "
        "no misuse found. Closed without a finding, deleted after the retention period."
    ),
    outcome_recorded_by="pfrei",
    outcome_recorded_at=NO_FINDING_CLOSED_AT,
)

_WB_OPENED = at(2026, 10, 29, 11, 0)
WHISTLEBLOWING = SeedCase(
    ticket=_case(
        48201,
        (
            _opened(_WB_OPENED, "pfrei", "whistleblowing_report"),
            Assign(_WB_OPENED, "pfrei", "pfrei"),
        ),
        opener="pfrei",
    ),
    trigger_kind="whistleblowing_report",
    trigger_reference="WB-2026-0042",
    trigger_summary=(
        "A report in the bank's whistleblowing system about shared credentials in a branch "
        "team. The report stays there; Legal approves before the case leaves open."
    ),
    subject="user:u10305",
    opened_by="pfrei",
    opened_at=_WB_OPENED,
)

_LEGAL_OPENED = at(2026, 10, 28, 10, 0)
LEGAL = SeedCase(
    ticket=_case(
        48203,
        (
            _opened(_LEGAL_OPENED, "ylang", "legal_request"),
            Assign(at(2026, 10, 28, 13, 0), "pfrei", "pfrei"),
            Transition(at(2026, 10, 28, 13, 0), "pfrei", "investigating"),
        ),
        opener="ylang",
    ),
    trigger_kind="legal_request",
    trigger_reference="LEG-REQ-2026-031",
    trigger_summary=(
        "Legal's reference for a request of the prosecutor's office about one employee's "
        "account activity in September. The request stays with Legal."
    ),
    subject="user:u10372",
    opened_by="ylang",
    opened_at=_LEGAL_OPENED,
)

CASES: Final = (HR, DLP, WHISTLEBLOWING, LEGAL)

UEBA = SeedTicket(
    id=UEBA_INCIDENT,
    type=TicketType.INCIDENT,
    title=(
        "UEBA risk: possible account compromise of Demo Employee F (u10341), scores 64 of 100 "
        "(high)"
    ),
    description_md=(
        "**Possible account compromise** reported from the UEBA risk page: the account may "
        "be used by someone else (verdict: likely victim).\n\n"
        "Reason: sign-ins from an unusual place right after a password reset.\n\n"
        "| Factor | Points | Weight |\n| --- | --- | --- |\n"
        "| Unusual location | 30 | 30 |\n| Off-hours activity | 18 | 20 |\n"
        "| Bulk downloads or staging | 16 | 25 |\n| HR signals | restricted | 25 |"
    ),
    priority=Priority.HIGH,
    classification=Classification.CONFIDENTIAL,
    group="soc-l2",
    sla_policy_id="incident-high",
    created_by="rkeller",
    events=(
        Created(at(2026, 10, 19, 8, 30), "rkeller"),
        Assign(at(2026, 10, 19, 8, 31), "rkeller", "rkeller"),
        Transition(at(2026, 10, 19, 8, 32), "rkeller", "in_progress"),
        Comment(
            at(2026, 10, 19, 11, 5),
            "rkeller",
            "The user confirmed the sign-ins were not theirs. Password reset and sessions "
            "revoked; no access to client data in the logs. Closed as a likely victim.",
        ),
        Transition(at(2026, 10, 19, 11, 10), "rkeller", "resolved"),
    ),
    discovered_at=at(2026, 10, 19, 8, 30),
)
"""Resolved before the scenario's work week (``vibesoar_demo_stories``: no live story)."""

TICKETS: Final = (*(c.ticket for c in CASES), UEBA)
"""The seeded work items of this module, in the catalogue (``tickets.TICKETS``)."""


@dataclass(frozen=True)
class InsiderRows:
    cases: list[Row]
    reveals: list[Row]
    approvals: list[Row]


def _approval(reveal: SeedReveal, step: int, decided: tuple[str, datetime, str]) -> Row:
    """One decided step of a reveal, as ``insider_cases.service._approval`` writes it."""
    approver, when, note = decided
    return {
        "id": demo_uuid("insider-approval", str(reveal.id), str(step)),
        "subject_type": ApprovalSubjectType.INSIDER_REVEAL,
        "subject_id": str(reveal.id),
        "step": step,
        "requested_by": reveal.requested_by,
        "approver_group_id": None,
        "approver_id": approver,
        "assigned_to": None,
        "decision": ApprovalDecision.APPROVE,
        "note": note,
        "created_at": when,
        "decided_at": when,
    }


def rows(kept: set[str]) -> InsiderRows:
    """The case records, reveals and reveal steps of the cases in ``kept``."""
    found = InsiderRows([], [], [])
    for case in CASES:
        if case.ticket.id not in kept:
            continue
        found.cases.append(
            {
                "ticket_id": case.ticket.id,
                "trigger_kind": case.trigger_kind,
                "trigger_reference": case.trigger_reference,
                "trigger_summary": case.trigger_summary,
                "trigger_ticket_id": case.trigger_ticket_id,
                "legal_entity_id": CH,
                "opened_by": case.opened_by,
                "opened_at": case.opened_at,
                "review_at": case.review_at,
                "config_sha256": INSIDER_V1_SHA256,
                "outcome_kind": case.outcome_kind,
                "outcome_reference": case.outcome_reference,
                "outcome_rationale": case.outcome_rationale,
                "outcome_recorded_by": case.outcome_recorded_by,
                "outcome_recorded_at": case.outcome_recorded_at,
                "receiving_reference": None,
                "receiving_recorded_on": None,
                "deleted_at": None,
            }
        )
        for reveal in case.reveals:
            found.reveals.append(
                {
                    "id": reveal.id,
                    "case_id": case.ticket.id,
                    "requested_by": reveal.requested_by,
                    "requested_at": reveal.requested_at,
                    "reason": reveal.reason,
                    "readers": list(reveal.readers),
                    "duration_days": reveal.duration_days,
                    "status": "approved",
                    "approved_at": reveal.approved_at,
                    "expires_at": reveal.expires_at,
                }
            )
            found.approvals.append(_approval(reveal, 1, reveal.hr))
            found.approvals.append(_approval(reveal, 2, reveal.legal))
    return found


ASSIGN = text("SELECT pseudonym_id FROM insider_subject_assign(:case_id, :entity_id, :subject_key)")
PSEUDONYM = text("SELECT pseudonym_id FROM insider_subject_pseudonym(:case_id)")
HOLD_NOTE_AT: Final = HOLD_ORDERED_AT
DLP_SIGNAL: Final = ("dlp-gateway", "seed-dlp-20261026-0871")
"""The DLP signal of SEC-INC-48198 (``operations.SIGNALS``): held with its incident."""


def _subject_key(entity_id: str, key: bytes) -> str:
    return hmac.new(key, entity_id.casefold().encode(), hashlib.sha256).hexdigest()


def link_subjects(session: Session, kept: set[str]) -> list[str]:
    """The subject link of every seeded case that has none and was never deleted (a case
    the retention sweep deleted keeps no link: it is never written again). Returns the
    case ids linked now."""
    key = secrets.token_bytes(32)
    linked: list[str] = []
    for case in CASES:
        case_id = case.ticket.id
        if case_id not in kept:
            continue
        deleted = session.scalar(
            select(InsiderCaseRecord.deleted_at).where(InsiderCaseRecord.ticket_id == case_id)
        )
        if deleted is not None:
            continue
        if session.execute(PSEUDONYM, {"case_id": case_id}).first() is not None:
            continue
        session.execute(
            ASSIGN,
            {
                "case_id": case_id,
                "entity_id": case.subject,
                "subject_key": _subject_key(case.subject, key),
            },
        )
        linked.append(case_id)
    return linked


def _hold_id(session: Session) -> str | None:
    return session.scalar(
        select(LegalHold.id).where(
            LegalHold.legal_reference == LEGAL_REFERENCE,
            LegalHold.ordered_by == "ylang",
            LegalHold.ordered_at == HOLD_ORDERED_AT,
        )
    )


def hold_note(hold_id: str) -> str:
    """Worded like ``legal_hold.ordered``'s note (``legal_holds.events``)."""
    return f"Y. Lang placed this work item under legal hold {hold_id}"


def write_hold(session: Session, kept: set[str]) -> str | None:
    """The legal hold over SEC-ITP-48199 and SEC-INC-48198 (found again, or ordered now
    with the next ``LH-<n>``), its objects, its three confirmed tasks and one note on each
    held ticket. ``None`` when the seed has not the two tickets."""
    held = (DLP_CASE, TRIGGER)
    if not set(held) <= kept:
        return None
    hold_id = _hold_id(session)
    if hold_id is None:
        hold_id = session.scalar(
            insert(LegalHold)
            .values(
                legal_reference=LEGAL_REFERENCE,
                reason=HOLD_REASON,
                status="active",
                ordered_by="ylang",
                ordered_at=HOLD_ORDERED_AT,
            )
            .returning(LegalHold.id)
        )
        assert hold_id is not None  # noqa: S101 - RETURNING of the row just written
    objects: list[Row] = [
        {
            "hold_id": hold_id,
            "object_kind": "ticket",
            "object_id": t,
            "ticket_id": t,
            "added_at": HOLD_ORDERED_AT,
        }
        for t in held
    ]
    signal = session.scalar(
        select(Signal.id).where(
            Signal.source_id == DLP_SIGNAL[0], Signal.external_id == DLP_SIGNAL[1]
        )
    )
    if signal is not None:
        objects.append(
            {
                "hold_id": hold_id,
                "object_kind": "signal",
                "object_id": str(signal),
                "ticket_id": TRIGGER,
                "added_at": HOLD_ORDERED_AT,
            }
        )
    session.execute(insert(LegalHoldObject).values(objects).on_conflict_do_nothing())
    tasks: list[Row] = [
        {
            "id": demo_uuid(DLP_CASE, "hold-task", product),
            "hold_id": hold_id,
            "product": product,
            "object_ref": what,
            "created_by": "ylang",
            "created_at": HOLD_ORDERED_AT + timedelta(minutes=2 + index),
            "confirmed_by": "ylang",
            "confirmed_at": confirmed,
            "product_reference": reference,
        }
        for index, (product, what, reference, confirmed) in enumerate(HOLD_TASKS)
    ]
    session.execute(insert(LegalHoldTask).values(tasks).on_conflict_do_nothing())
    notes: list[Row] = [
        {
            "id": demo_uuid(ticket_id, "legal-hold-note", hold_id),
            "ticket_id": ticket_id,
            "kind": ActivityKind.SYSTEM,
            "actor_id": "ylang",
            "via": None,
            "text_md": hold_note(hold_id),
            "entity_ref": None,
            "event_ref": None,
            "classification": Classification.CID,
            "contains_cid": False,
            "visibility": ActivityVisibility.INTERNAL,
            "version": 1,
            "created_at": HOLD_NOTE_AT,
        }
        for ticket_id in held
    ]
    session.execute(insert(ActivityEntry).values(notes).on_conflict_do_nothing())
    return hold_id


LINKED_ROWS: Final = {
    "insider_case_subjects": len(CASES),
    "legal_holds": 1,
    "legal_hold_objects": 3,
    "legal_hold_tasks": len(HOLD_TASKS),
    "activity_entries": 2,
}
"""The rows :func:`link` writes on a fresh database, by table (the seed tests count them):
a subject link per case; the hold, its two tickets and the DLP signal, its tasks, and its
note on each held ticket."""


def link(session: Session, kept: set[str]) -> None:
    """Everything of this module that the table rows cannot write (module doc)."""
    link_subjects(session, kept)
    write_hold(session, kept)
