"""The seam to the breach records (ADR 0028 PD3, PD5; AN-011 here, AN-013 behind it).

A submission to a regime of the privacy family (a regime whose ``ticketTypes`` include
``data_breach``: ``fadp-art24``, ``gdpr-art33``, ``gdpr-art34``) is accepted only when the
breach has an **approved draft** for that regime and rule: the authority draft or the
data-subject notice, written by one person and approved by a group-scoped ``approver`` of
the controller's DPO team, bound to its hash (PD3). The drafts live in AN-013's store
(``breach_drafts``, ``breach_notices``); this module only defines what the compliance
routes ask it.

:class:`BreachRecords` is that question. AN-013's store (``vibesoar_api.breaches.store``)
answers it: it installs itself with :func:`install_breach_records` when the breach module is
imported (app discovery). Until then, and in a process without it, :class:`NoBreachRecords`
answers: it knows no draft, so **every** privacy submission is refused with
``409 draft_not_approved`` (fail closed), it gives no assessment, and it knows no notice
sent and no dispensation, so every data-subject clock runs. Tests set another one with
:func:`use_breach_records`.

**The data-subject clocks in the views** (AN-059). :meth:`BreachRecords.notice_states`
says, per breach, when the first notice to the persons concerned was recorded as sent, and
the dispensation in force: ``subjectInformationNeeded`` ``no`` or ``dispensed`` in the
current revision while the controller's DPO has it signed off. The compliance views mark
the clocks the regime data marks ``satisfiedByNotice`` with them, exactly as the breach's
closure counts them (``vibesoar_api.breaches.workflow.closure_blockers``).

**The dispensation's sign-off time** (AN-110). A dispensation's ``decidedAt`` is the
instant the DPO signed the revision off, which moved the breach's ``updatedAt``. Where the
breach masks its dates for the reader, the compliance views withhold it as the breach
register does (AN-107), unless the reader signed it off:
:meth:`BreachRecords.withholds_dispensation_time` asks the breach module's rule
(``vibesoar_api.breaches.times``), which this module cannot import (the breach module
imports the compliance service). It decides from the loaded ticket and the reader alone, so
it costs no statement. :class:`NoBreachRecords` withholds every time (fail closed).
"""

from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import datetime
from typing import Final, Protocol

from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.kernel.principal import Principal
from vibesoar_api.tickets.service import LoadedTicket
from vibesoar_compliance import BreachFacts, RegimeDocument
from vibesoar_compliance.config.vocabulary import PRIVACY_TYPE
from vibesoar_contracts.compliance import DeadlineDispensation


def is_privacy_regime(doc: RegimeDocument) -> bool:
    """A regime of the privacy family (ADR 0028 PD5): it applies to ``data_breach``
    tickets. Decided by the data, so a fourth privacy regime needs no code."""
    return PRIVACY_TYPE in doc.ticket_types


@dataclass(frozen=True)
class NoticeState:
    """What a breach's records say about informing the persons concerned (AN-059).

    ``sent_at``: the first notice recorded as sent (it meets a data-subject clock, late if
    after the due time). ``dispensation``: the decision that nobody is informed, while the
    revision that holds it is the current one and signed off; ``None`` otherwise, so a
    later revision makes the clock run again with its due time unchanged."""

    sent_at: datetime | None = None
    dispensation: DeadlineDispensation | None = None


class BreachRecords(Protocol):
    """What the compliance routes ask the breach records (AN-013)."""

    async def has_approved_draft(
        self,
        session: AsyncSession,
        ticket: LoadedTicket,
        regime_id: str,
        rule_id: str,
        *,
        notice_rule: bool,
        approved_by: datetime | None = None,
    ) -> bool:
        """Whether the breach has a draft for this regime's rule whose four-eyes approval
        is in force: approved, bound to the hash of the text as it is. ``notice_rule``: the
        regime data marks the rule ``satisfiedByNotice`` in every version in flight
        (``service.met_by_notice``, AN-051); then an approved notice counts too.
        ``approved_by``: only an approval decided at or before that time counts (a
        submission is made after its approval, AN-090)."""
        ...

    async def breach_facts(self, session: AsyncSession, ticket: LoadedTicket) -> BreachFacts | None:
        """The current assessment of a ``data_breach`` ticket, for the signals of the
        privacy regimes; ``None`` when there is none (or for any other ticket)."""
        ...

    async def notice_states(
        self, session: AsyncSession, tickets: Sequence[LoadedTicket]
    ) -> dict[str, NoticeState]:
        """The :class:`NoticeState` per ``data_breach`` ticket among ``tickets`` (the caller
        reads them); other tickets are left out."""
        ...

    def withholds_dispensation_time(
        self, principal: Principal, ticket: LoadedTicket, dispensation: DeadlineDispensation
    ) -> bool:
        """Whether ``dispensation.decidedAt`` (the breach's sign-off time) is withheld from
        ``principal`` on ``ticket`` (AN-110). Pure: no statement."""
        ...


class NoBreachRecords:
    """No breach store yet (before AN-013): no draft is ever approved, no assessment is
    known. Every privacy submission is refused; nothing is suggested from an assessment."""

    async def has_approved_draft(
        self,
        session: AsyncSession,
        ticket: LoadedTicket,
        regime_id: str,
        rule_id: str,
        *,
        notice_rule: bool,
        approved_by: datetime | None = None,
    ) -> bool:
        del session, ticket, regime_id, rule_id, notice_rule, approved_by
        return False

    async def breach_facts(self, session: AsyncSession, ticket: LoadedTicket) -> BreachFacts | None:
        del session, ticket
        return None

    async def notice_states(
        self, session: AsyncSession, tickets: Sequence[LoadedTicket]
    ) -> dict[str, NoticeState]:
        del session, tickets
        return {}

    def withholds_dispensation_time(
        self, principal: Principal, ticket: LoadedTicket, dispensation: DeadlineDispensation
    ) -> bool:
        """Fail closed: without the breach module's rule, every sign-off time is withheld."""
        del principal, ticket, dispensation
        return True


DEFAULT_RECORDS: Final[BreachRecords] = NoBreachRecords()
"""The breach records of a process without the breach module: refuse every draft."""
_RECORDS: ContextVar[BreachRecords | None] = ContextVar("vibesoar_api_breach_records", default=None)
_INSTALLED: list[BreachRecords] = []


def install_breach_records(records: BreachRecords) -> None:
    """The breach module's store becomes the records of this process (AN-013)."""
    _INSTALLED[:] = [records]


def breach_records() -> BreachRecords:
    """The breach records the compliance routes ask now: the installed store, else
    :data:`DEFAULT_RECORDS`, unless :func:`use_breach_records` set others."""
    return _RECORDS.get() or (_INSTALLED[0] if _INSTALLED else DEFAULT_RECORDS)


@contextmanager
def use_breach_records(records: BreachRecords) -> Iterator[BreachRecords]:
    """Ask ``records`` inside the ``with`` block (tests)."""
    token = _RECORDS.set(records)
    try:
        yield records
    finally:
        _RECORDS.reset(token)
