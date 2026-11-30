"""The hand-over for KN-015: a staff report becomes one queued worker job, in the
source's raw shape, without the employee's free text."""

import json
from datetime import UTC, datetime

import pytest
from pydantic import ValidationError
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.signals import (
    PortalReportSignal,
    ReportedMailSignal,
    queue_portal_report,
    queue_reported_mail,
)

REPORT_ID = "0b6f3c1e-2d4a-4e8f-9a1b-3c5d7e9f1a2b"


async def _jobs(session: AsyncSession) -> list[dict[str, object]]:
    rows = await session.execute(
        text(
            "SELECT queue_name, task_name, queueing_lock, args FROM procrastinate_jobs "
            "WHERE task_name = 'vibesoar.signals.ingest_reported' ORDER BY id"
        )
    )
    return [dict(r._mapping) for r in rows]


async def test_a_portal_report_is_queued_once(session: AsyncSession) -> None:
    report = PortalReportSignal(
        report_id=REPORT_ID,
        submitted_at=datetime(2026, 10, 30, 9, 0, tzinfo=UTC),
        submitted_by="jmeier",
        category="phishing",
    )
    await queue_portal_report(session, ticket_id="SEC-RPT-0001", report=report)
    await queue_portal_report(session, ticket_id="SEC-RPT-0001", report=report)
    [job] = await _jobs(session)
    assert job["queue_name"] == "signals"
    assert job["queueing_lock"] == f"signal:portal:{REPORT_ID}"
    args = job["args"]
    assert isinstance(args, dict)
    assert (args["source_id"], args["ticket_id"], args["kind"]) == (
        "portal",
        "SEC-RPT-0001",
        "portal_report",
    )
    assert json.loads(str(args["payload"])) == {
        "reportId": REPORT_ID,
        "submittedAt": "2026-10-30T09:00:00+00:00",
        "submittedBy": "jmeier",
        "category": "phishing",
    }


async def test_a_reported_mail_is_queued_for_the_report_phishing_source(
    session: AsyncSession,
) -> None:
    """A second report of the same mail is never dropped: each has its own queueing lock."""
    mail = ReportedMailSignal(
        message_id="<20261030.1@invoices-portal.example>",
        reported_by="jmeier@privatbank.example",
        reported_at=datetime(2026, 10, 30, 9, 0, tzinfo=UTC),
        original_sender="billing@invoices-portal.example",
        original_subject="Offene Rechnung",
        verdict_hint="phish",
    )
    await queue_reported_mail(session, ticket_id="SEC-RPT-0002", mail=mail)
    colleague = mail.model_copy(update={"reported_by": "u10003@privatbank.example"})
    await queue_reported_mail(session, ticket_id="SEC-RPT-0003", mail=colleague)
    job, second = await _jobs(session)
    assert job["queueing_lock"] != second["queueing_lock"]
    args = job["args"]
    assert isinstance(args, dict)
    assert args["source_id"] == "report-phishing"
    payload = json.loads(str(args["payload"]))
    assert payload["original"]["from"] == "billing@invoices-portal.example"


@pytest.mark.parametrize(
    "fields",
    [
        {"category": "free text"},
        {"submitted_by": "Jana Meier"},
        {"device_name": "laptop; DROP TABLE"},
        {"report_id": "not-a-uuid"},
    ],
)
def test_only_catalog_values_and_ids_are_accepted(fields: dict[str, str]) -> None:
    base: dict[str, object] = {
        "report_id": REPORT_ID,
        "submitted_at": datetime(2026, 10, 30, tzinfo=UTC),
        "submitted_by": "jmeier",
        "category": "phishing",
    }
    with pytest.raises(ValidationError):
        PortalReportSignal.model_validate({**base, **fields})
