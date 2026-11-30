"""Hand-off of reported mails to the signal store (KN-013).

A security report about a mail also becomes a signal of the ``portal`` source ("Report
phishing"), linked to the new ``SEC-RPT`` work item. The signals module owns the store;
it registers its intake with :func:`set_signal_intake` (for example in its ``setup(app)``
hook). Until one is registered the default intake records nothing, so a report is never
lost or blocked because the signal store is missing.

The intake runs in the request's transaction: the report and its signal are stored
together or not at all. It receives no free text, only ids, enums and times.
"""

from dataclasses import dataclass
from datetime import datetime
from typing import Protocol

from fastapi import FastAPI, Request
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.portal import AffectedItem, SecurityReportCategory

PORTAL_SOURCE = "portal"
STATE_KEY = "portal_signal_intake"


@dataclass(frozen=True)
class ReportedMail:
    ticket_id: str
    reporter_id: str
    category: SecurityReportCategory
    affected: tuple[AffectedItem, ...]
    occurred_at: datetime
    received_at: datetime
    source_id: str = PORTAL_SOURCE


class SignalIntake(Protocol):
    async def __call__(self, session: AsyncSession, report: ReportedMail) -> None: ...


async def no_intake(session: AsyncSession, report: ReportedMail) -> None:
    """Default while no signal store is registered: nothing to record."""
    del session, report


def set_signal_intake(app: FastAPI, intake: SignalIntake) -> None:
    setattr(app.state, STATE_KEY, intake)


def get_signal_intake(request: Request) -> SignalIntake:
    """FastAPI dependency: the registered intake, else :func:`no_intake`."""
    intake: SignalIntake | None = getattr(request.app.state, STATE_KEY, None)
    return intake if intake is not None else no_intake


def concerns_mail(category: SecurityReportCategory, affected: tuple[AffectedItem, ...]) -> bool:
    return category is SecurityReportCategory.PHISHING_MAIL or AffectedItem.MY_MAIL in affected
