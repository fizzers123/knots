"""Hand staff reports to the signal intake (for KN-015).

The portal creates its work item (``SEC-RPT-…``) and then calls one of these in the same
transaction. They queue the worker task ``vibesoar.signals.ingest_reported`` (Procrastinate,
durable, NFR-12) with the report in the source's raw shape; the worker validates it again,
normalises it like every other source and stores it as a signal linked to the work item
(``correlated``). Nothing is stored here, so the signal store has a single writer.

Only catalog values and ids go in: the employee's free-text justification never becomes
part of a signal. A report mentioning a mail also creates a signal of the "Report
phishing" source (``queue_reported_mail``).
"""

import hashlib
import json
from typing import Literal

from pydantic import AwareDatetime, Field
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.base import ContractModel
from vibesoar_contracts.ids import Sha256Hex, TicketId, UserId, Uuid
from vibesoar_db.queueing import BACKGROUND_PRIORITY, defer_unless_queued

TASK = "vibesoar.signals.ingest_reported"
QUEUE = "signals"

PortalCategory = Literal[
    "phishing", "malware", "lost_device", "suspicious_call", "data_leak", "other"
]


class PortalReportSignal(ContractModel):
    """A security report from the staff portal, as the ``portal`` source publishes it."""

    report_id: Uuid
    submitted_at: AwareDatetime
    submitted_by: UserId
    category: PortalCategory
    device_name: str | None = Field(default=None, pattern=r"^[A-Za-z0-9][A-Za-z0-9-]{0,62}$")


class ReportedMailSignal(ContractModel):
    """A mail an employee reported, as the "Report phishing" mailbox publishes it."""

    message_id: str = Field(pattern=r"^[A-Za-z0-9._:@<>+=-]{1,200}$")
    reported_by: str = Field(min_length=3, max_length=320, pattern=r"^[^\s@]+@[^\s@]+$")
    reported_at: AwareDatetime
    original_sender: str = Field(min_length=3, max_length=320, pattern=r"^[^\s@]*@?[^\s@]+$")
    original_subject: str = Field(default="", max_length=1000)
    attachment_sha256: list[Sha256Hex] = Field(default_factory=list, max_length=20)
    verdict_hint: Literal["phish", "spam", "clean", "unknown"] = "unknown"


async def _defer(
    session: AsyncSession,
    *,
    source_id: str,
    ticket_id: str,
    item_id: str,
    kind: str,
    payload: dict[str, object],
) -> None:
    """Queue one report for the intake, once: the queueing lock refuses the same report
    while it is already queued, and that refusal is no error."""
    args = {
        "source_id": source_id,
        "ticket_id": ticket_id,
        "item_id": item_id,
        "kind": kind,
        "payload": json.dumps(payload, separators=(",", ":")),
    }
    await defer_unless_queued(
        session,
        queue=QUEUE,
        task_name=TASK,
        priority=BACKGROUND_PRIORITY,
        queueing_lock=f"signal:{source_id}:{item_id}"[:250],
        args=args,
    )


async def queue_portal_report(
    session: AsyncSession, *, ticket_id: TicketId, report: PortalReportSignal
) -> None:
    payload: dict[str, object] = {
        "reportId": report.report_id,
        "submittedAt": report.submitted_at.isoformat(),
        "submittedBy": report.submitted_by,
        "category": report.category,
    }
    if report.device_name is not None:
        payload["deviceName"] = report.device_name
    await _defer(
        session,
        source_id="portal",
        ticket_id=ticket_id,
        item_id=report.report_id,
        kind="portal_report",
        payload=payload,
    )


def report_id(mail: ReportedMailSignal) -> str:
    """One report of one mail by one person at one time: two colleagues reporting the same
    mail are two reports, never one dropped as a re-delivery (the worker's normaliser
    derives the same id)."""
    parts = (mail.message_id, mail.reported_by.lower(), mail.reported_at.isoformat())
    return "rpt-" + hashlib.sha256("\x1f".join(parts).encode()).hexdigest()[:40]


async def queue_reported_mail(
    session: AsyncSession, *, ticket_id: TicketId, mail: ReportedMailSignal
) -> None:
    payload: dict[str, object] = {
        "messageId": mail.message_id,
        "reportedBy": mail.reported_by,
        "reportedAt": mail.reported_at.isoformat(),
        "original": {
            "from": mail.original_sender,
            "subject": mail.original_subject,
            "attachments": [{"sha256": digest} for digest in mail.attachment_sha256],
        },
        "verdictHint": mail.verdict_hint,
    }
    await _defer(
        session,
        source_id="report-phishing",
        ticket_id=ticket_id,
        item_id=report_id(mail),
        kind="reported_mail",
        payload=payload,
    )
