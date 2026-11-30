"""The events, audited reads and notifications of insider cases (ADR 0029 IR10).

**One event per mutating call**, on the case's ticket (aggregate ``ticket``): one audit
record and one system note in the case's activity. A comment is the one exception in
shape, not in number: its ``comment.created`` event is the audit record and the comment
itself is the activity entry (as ``activity.service.create_comment``). Events are written
in system scope with the person as actor: a ``hr_case_officer`` or ``legal_counsel``
decides steps of cases above their clearance, and the outbox check (0040) refuses a
person's event on a ticket the person's row level security does not see.

**Payloads** carry ids, kinds, counts and the pseudonym id, never the subject, never a
title (there is none but the fixed one), and every free text as SHA-256 only. The note's
sentence names the pseudonym label at most.

**Reads.** ``getInsiderCase``, ``listInsiderCaseActivity`` and ``getInsiderCaseEvidence``
are each one ``insider.case_read`` audit record (IR3: every read of a case is a sensitive
read); a read that shows the identity (``getCaseSubject``, or one of those by a reveal
holder, who reads without the second pseudonymising pass) is one more,
``insider.subject_read``. Both are committed before the answer leaves, never an activity.

**A file download** (``downloadInsiderCaseFile``, AN-061, ``files``) is one
``insider.file_read`` audit record (a sensitive read: the action ends in ``_read``, aggregate
``insider_case`` like the case reads) and one system note in the case's activity naming the
file by its pseudonymised name. A stored hash that does not match is one
``insider.file_hash_mismatch`` (outcome ``failure``) and one system note, so the team sees
it. The file name never enters the audit payload (its SHA-256 only): the note is written by
this module, linked to its event (``event_ref``), as a comment is.

**Notifications** say only that a case needs a decision (kind ``insider_decision``) or,
for the DPO team that owns the ``insider`` domain, that a reveal was granted (kind
``insider_reveal_granted``: the case id, the date and the approvers are the notification's
ticket, time and actor; never whom). A notification row holds a kind and ids only
(NFR-07): neither the title nor the subject can reach it.
"""

import hashlib
from collections.abc import Collection, Iterable
from datetime import datetime
from typing import Final

from fastapi import Request
from pydantic import JsonValue
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.audit.reads import client_ip
from vibesoar_api.kernel.events import emit
from vibesoar_api.kernel.principal import Principal
from vibesoar_audit.chain import Outcome, normalize_ip
from vibesoar_audit.writer import AUDIT_META_KEY
from vibesoar_contracts.enums import Role
from vibesoar_db.models import GroupMember, Notification, OutboxEvent, User
from vibesoar_db.rls import system_writes

CASE_OPENED: Final = "insider.case_opened"
INVESTIGATION_STARTED: Final = "insider.investigation_started"
REFERRED: Final = "insider.referred"
CLOSED: Final = "insider.closed"
REVEAL_REQUESTED: Final = "insider.reveal_requested"
REVEAL_DECIDED: Final = "insider.reveal_decided"
REVEAL_EXPIRED: Final = "insider.reveal_expired"
COLLECTION_REQUESTED: Final = "insider.collection_requested"
COLLECTION_DECIDED: Final = "insider.collection_decided"
EXTENSION_REQUESTED: Final = "insider.extension_requested"
EXTENDED: Final = "insider.extended"
EXTENSION_REJECTED: Final = "insider.extension_rejected"
START_REQUESTED: Final = "insider.start_requested"
START_DECIDED: Final = "insider.start_decided"
DELETED: Final = "insider.deleted"
CASE_RAISED: Final = "insider.case_raised"
COMMENT_CREATED: Final = "comment.created"
CASE_READ: Final = "insider.case_read"
SUBJECT_READ: Final = "insider.subject_read"
FILE_READ: Final = "insider.file_read"
FILE_HASH_MISMATCH: Final = "insider.file_hash_mismatch"
AGGREGATE: Final = "insider_case"

DECISION_NOTIFICATION: Final = "insider_decision"
"""In-app: "An insider risk case needs your decision", with the link, and nothing else."""
REVEAL_NOTIFICATION: Final = "insider_reveal_granted"
"""In-app, for the DPO team: a reveal happened on this case (never whom; ADR 0029 Q3)."""
MAX_RECIPIENTS: Final = 50

VERBS: Final = {
    CASE_OPENED: "opened this insider risk case",
    INVESTIGATION_STARTED: "started the investigation",
    REFERRED: "referred this case to",
    CLOSED: "closed this case",
    REVEAL_REQUESTED: "asked HR and Legal to reveal",
    REVEAL_DECIDED: "decided a reveal step for",
    REVEAL_EXPIRED: "ended a reveal of",
    COLLECTION_REQUESTED: "asked Legal to approve a review of existing logs",
    COLLECTION_DECIDED: "decided a review of existing logs",
    EXTENSION_REQUESTED: "asked Legal to extend the review date",
    EXTENDED: "extended the review date",
    EXTENSION_REJECTED: "kept the review date",
    START_REQUESTED: "asked Legal to approve the start of the investigation",
    START_DECIDED: "decided the start of the investigation",
    DELETED: "deleted the subject link and the evidence copies of this case",
    CASE_RAISED: "raised the classification of this case",
}


def sha256(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


async def emit_on_case(
    session: AsyncSession,
    event_type: str,
    case_id: str,
    actor_id: str | None,
    payload: dict[str, JsonValue],
    *,
    object_text: str | None = None,
) -> None:
    """One event on the case, in system scope, flushed."""
    body: dict[str, JsonValue] = {"verb": VERBS[event_type], **payload}
    if object_text is not None:
        body["object"] = object_text
    async with system_writes(session):
        emit(
            session,
            event_type=event_type,
            aggregate_type="ticket",
            aggregate_id=case_id,
            actor_id=actor_id,
            payload={"ticketId": case_id, **body},
        )


def audit_meta(request: Request | None) -> dict[str, JsonValue]:
    """The audit record's outcome (success) and the caller's address, if known."""
    meta: dict[str, JsonValue] = {"outcome": Outcome.SUCCESS.value}
    try:
        ip = normalize_ip(client_ip(request))
    except ValueError:
        ip = None
    if ip is not None:
        meta["sourceIp"] = ip
    return meta


async def record_reads(
    session: AsyncSession,
    principal: Principal,
    case_id: str,
    request: Request | None,
    now: datetime,
    *,
    what: str,
    identity: bool,
    pseudonym_id: str,
) -> None:
    """``insider.case_read``, and ``insider.subject_read`` when the identity is shown;
    committed before the answer (never an activity)."""
    kinds = [CASE_READ, SUBJECT_READ] if identity else [CASE_READ]
    if what == "subject":
        kinds = [SUBJECT_READ]
    async with system_writes(session):
        for kind in kinds:
            session.add(
                OutboxEvent(
                    event_type=kind,
                    aggregate_type=AGGREGATE,
                    aggregate_id=case_id,
                    actor_id=principal.user_id,
                    payload={
                        "ticketId": case_id,
                        "read": what,
                        "pseudonymId": pseudonym_id,
                        AUDIT_META_KEY: audit_meta(request),
                    },
                    activity_processed_at=now,
                )
            )
    await session.commit()


async def people(
    session: AsyncSession, roles: Collection[Role], group: str, exclude: Iterable[str]
) -> list[str]:
    """Active members of ``group`` holding one of ``roles`` in the directory cache."""
    excluded = set(exclude)
    rows = await session.scalars(
        select(User.id)
        .join(GroupMember, GroupMember.user_id == User.id)
        .where(
            GroupMember.group_id == group,
            User.active.is_(True),
            User.roles.overlap([r.value for r in roles]),
        )
        .order_by(User.id)
        .limit(MAX_RECIPIENTS)
    )
    return [u for u in rows if u not in excluded]


async def notify(
    session: AsyncSession, kind: str, user_ids: Iterable[str], case_id: str, actor_id: str | None
) -> int:
    """One notification per person: the kind and ids only (NFR-07)."""
    recipients = sorted(set(user_ids))
    async with system_writes(session):
        for user_id in recipients:
            session.add(
                Notification(user_id=user_id, kind=kind, ticket_id=case_id, actor_id=actor_id)
            )
    return len(recipients)
